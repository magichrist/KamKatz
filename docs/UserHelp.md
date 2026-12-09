# KamKatz User Help

KamKatz is a local-first CLI for authorized assessment of IP cameras, NVRs, DVRs and CCTV/VMS infrastructure. Use it only on systems you own or have explicit written permission to test.

This guide is organized around the five things you normally want to do, in order. Every command supports `-h` / `--help`.

```text
./kamkatz.py <command> [subcommand] [arguments] [options]
```

---

## Contents

1. [Scan the network](#1-scan-the-network)
2. [Find exploits on one IP](#2-find-exploits-on-one-ip)
3. [Get its traffic](#3-get-its-traffic)
4. [Replay the saved traffic](#4-replay-the-saved-traffic)
5. [Identify the camera model and details](#5-identify-the-camera-model-and-details)
6. [Command reference](#6-command-reference)
7. [Top-level options](#7-top-level-options)
8. [Safety defaults](#8-safety-defaults)
9. [Default locations and exit codes](#9-default-locations-and-exit-codes)

---

## 1. Scan the network

Start with the whole segment. The default profile is `quick` (10 common camera ports); use `standard`, `full` or `wide` for deeper coverage.

```bash
./kamkatz.py 192.168.1.0/24 --profile quick
```

Useful variants:

```bash
./kamkatz.py 192.168.1.0/24 --profile full -p 80,443,554,8000,8080
./kamkatz.py 192.168.1.0/24 --shallow                 # faster, rougher fingerprints
./kamkatz.py 192.168.1.0/24 -f targets.txt            # targets from a file
./kamkatz.py discover 192.168.1.0/24                  # discovery-focused run
```

What you get:

- Hosts responding, with vendor hypotheses and open ports.
- Camera-class devices identified from evidence (a router or modem is reported as unidentified, not as a camera).
- Findings from the built-in verification checks.
- Login surfaces and media endpoints discovered during the web fingerprint pass.

Notes:

- Credential testing is **off** by default. Pass `--creds` only when you are authorized to test default credentials.
- State-changing verification is **off** by default. `--exploit` unlocks it; never use it on production devices without approval.
- `--config FILE` loads operator defaults from `kamkatz.toml`.

---

## 2. Find exploits on one IP

Once you have a host, narrow down to it.

List the bundled exploit/check catalogue and filter it:

```bash
./kamkatz.py --exploits
./kamkatz.py --exploits --vendor Hikvision --details
./kamkatz.py --exploits --cve CVE-2017-7921
```

Inspect the verification modules:

```bash
./kamkatz.py checks list
./kamkatz.py checks search auth-bypass
```

Run checks against the single host. A normal host scan already runs the safe checks; these commands give you control over which ones run:

```bash
./kamkatz.py 192.168.1.103                    # all safe checks for this host
./kamkatz.py 192.168.1.103 --only hikvision_auth_bypass,wificam_cred_leak
./kamkatz.py 192.168.1.103 --skip default_credentials
./kamkatz.py checks run hikvision_auth_bypass 192.168.1.103 --dry-run
```

Then look up the matching vulnerability knowledge-base entry:

```bash
./kamkatz.py vuln search "Hikvision"
./kamkatz.py vuln search --cve CVE-2017-7921
./kamkatz.py vuln show hikvision-auth-bypass
```

Important: a matching CVE, SearchSploit result or Metasploit module is **not** proof that the camera is vulnerable. Findings state their evidence and confidence; product-string matches are `possible`, not `confirmed`.

---

## 3. Get its traffic

Capture on a machine that can actually see the camera traffic. A normal workstation on a switched network cannot see camera-to-NVR unicast traffic: you need a SPAN/mirror port, a TAP, or an in-line observation point. Promiscuous mode does not change that.

Discover capture interfaces and check preconditions first:

```bash
./kamkatz.py capture interfaces
./kamkatz.py capture preflight --interface en0 --duration 5m 192.168.1.103
```

Start a bounded capture:

```bash
./kamkatz.py capture start --interface en0 --duration 5m \
    --output /tmp/camera.pcapng 192.168.1.103
```

Bounded options: `--max-size`, `--max-packets`, `--snaplen`, `--ring-buffer` + `--ring-files`, `--buffer-size`, and a BPF `--filter`. Use `capture status <id>` and `capture stop <id>` to manage a running job, and `capture list` to see jobs.

If you already have a capture, import it instead:

```bash
./kamkatz.py capture import /path/to/existing.pcapng --asset-id 192.168.1.103
```

Analyze it offline:

```bash
./kamkatz.py capture inspect /tmp/camera.pcapng
./kamkatz.py traffic conversations /tmp/camera.pcapng
./kamkatz.py traffic protocols /tmp/camera.pcapng
./kamkatz.py traffic streams /tmp/camera.pcapng
./kamkatz.py traffic rtp /tmp/camera.pcapng
./kamkatz.py traffic findings /tmp/camera.pcapng
```

All `traffic` commands are offline: they never capture and never transmit. TLS payloads are reported as metadata only unless valid decryption material is explicitly supplied.

Reconstruct supported RTP media when the capture contains H.264/H.265:

```bash
./kamkatz.py capture media /tmp/camera.pcapng --json
```

The quality report states coverage honestly (`complete`, `partial`, `insufficient-data` or `unsupported`) — incomplete or encrypted captures are never reported as complete video.

---

## 4. Replay the saved traffic

There are four deliberately separate replay modes. Start with offline replay — it is the default and never touches the network.

```bash
./kamkatz.py replay inspect /tmp/camera.pcapng
./kamkatz.py replay offline /tmp/camera.pcapng --json-out /tmp/replay.json
./kamkatz.py replay offline /tmp/camera.pcapng --from 10s --to 60s --protocol rtsp
./kamkatz.py replay compare /tmp/camera.pcapng --against /tmp/replay.json
```

- `replay offline` re-runs the analyzers against the immutable capture. It opens no socket, records analyzer/data-pack versions, and is deterministic for a given input and version.
- `replay compare` diffs a capture against a prior analysis.
- `replay semantic` sends typed protocol transactions to an approved local simulator. It does **not** retransmit the original packets.
- `replay network` is raw packet replay. It is disabled by default, requires a dedicated lab profile, an interface/target allowlist and explicit confirmation. It rejects production/default-route interfaces. It reports packet delivery, **not** a working camera session (TCP state, authentication and TLS will not survive replay).

Explore the lab controls before transmitting:

```bash
./kamkatz.py replay network profiles
./kamkatz.py replay network validate --profile lab-eth1 /tmp/camera.pcapng
./kamkatz.py replay network plan --profile lab-eth1 /tmp/camera.pcapng
```

Example of the lab-only transmit form, only after your lab profile is approved:

```bash
./kamkatz.py replay network run /tmp/camera.pcapng \
    --profile lab-eth1 --confirm-isolated-lab --confirm
```

Every replay operation is audited, including denied ones.

---

## 5. Identify the camera model and details

Fingerprinting happens automatically during a scan, but you can ask directly.

Focused recon on one host:

```bash
./kamkatz.py inspect 192.168.1.103
```

Browse the identity and protocol intelligence:

```bash
./kamkatz.py --vendors
./kamkatz.py vendors show hikvision
./kamkatz.py vendors coverage
./kamkatz.py --adapters
./kamkatz.py protocols show hikvision_isapi
```

Read the device's capabilities and stream inventory:

```bash
./kamkatz.py camera capabilities 192.168.1.103 --output /tmp/capabilities.json
./kamkatz.py camera streams 192.168.1.103
```

View or snapshot the live stream (never rendered inside the terminal):

```bash
./kamkatz.py camera view 192.168.1.103 --backend auto --profile main
./kamkatz.py camera snapshot 192.168.1.103 --output /tmp/snapshot.jpg
```

Read-only hardware state:

```bash
./kamkatz.py camera controls read 192.168.1.103
./kamkatz.py camera ptz status 192.168.1.103
```

Correlate the identified product with advisories:

```bash
./kamkatz.py vuln search --product "DS-2CD"
```

How to read the result:

- Identity is a hypothesis with evidence, a confidence band and alternative hypotheses — not a single claimed truth.
- ONVIF-compatible behavior or a WS-Discovery response is **not** official ONVIF conformance; only an exact model/firmware listing counts.
- Generic web servers, captive portals and consumer routers are deliberately left unidentified instead of being labelled a camera.
- IR-cut filter state is not evidence of an IR illuminator; they are separate capabilities.

---

## 6. Command reference

| Command | Purpose |
| --- | --- |
| `scan`, `assess` | Full assessment; `assess` is explicitly non-destructive |
| `discover`, `inspect` | Discovery-focused and single-target recon |
| `checks` | List, search and run verification modules |
| `protocols` | List/show protocol adapters and tooling availability |
| `vendors` | List/show vendor profiles and coverage |
| `vuln` | Browse and search the vulnerability knowledge base |
| `camera` | Streams, live view, snapshots, capabilities, controls, PTZ |
| `capture` | Interfaces, preflight, bounded PCAPNG capture, import, inspect, media |
| `traffic` | Offline conversations, protocols, streams, RTP and findings |
| `replay` | Inspect, offline analysis, compare, semantic and isolated lab replay |
| `playback` | Play a recorded media artifact |
| `firmware` | Offline firmware inspection, extraction, SBOM, analysis |
| `msf`, `integrations` | Metasploit catalogue/checks and optional tool diagnostics |
| `profile`, `config`, `doctor`, `version` | Profiles, configuration, platform diagnostics, version |

Top-level modes: `--exploits`, `--vendors`, `--adapters`, `--checks`, `--templates`, `--enrich-nvd`, `--enrich-kev`.

The interactive keyboard-first terminal UI is available with `./kamkatz.py --tui` (or `./kamkatz.py tui`). It calls the same services as the CLI.

---

## 7. Top-level options

| Group | Options |
| --- | --- |
| Discovery | `--profile {quick,standard,full,wide}`, `-p/--ports`, `--shallow`, `--screenshots`, `--screenshot-timeout SEC`, `--geoip`, `--geoip-url URL` |
| Exploitation | `--exploit`, `--only IDS`, `--skip IDS`, `--no-checks`, `--no-templates`, `--creds`, `--no-creds`, `--no-streams`, `--snmp-community COMMUNITY`, `--no-logins`, `--no-onvif`, `--onvif`, `--cred-attempts N`, `--cred-delay SEC`, `--template-dir DIR` |
| Pacing | `-c/--concurrency`, `--hosts-at-once`, `-t/--timeout`, `--connect-timeout`, `--rate-delay`, `--retries`, `--proxy` |
| Output | `-o/--out`, `--min-severity`, `--operator`, `-q/--quiet`, `--no-banner`, `--profile-resources` |
| Scope/safety | `--config FILE`, `--scope FILE` (hidden from help; still enforced when supplied) |

Target syntax: plain IP, CIDR, `10.0.0.1-50` range, hostname or URL. `-f FILE` reads one target per line.

---

## 8. Safety defaults

- Every network operation goes through the central scope policy. A denied operation opens no socket and starts no network-active process.
- Credential testing and state-changing verification require explicit opt-in (`--creds`, `--exploit`).
- Imported PoCs, templates and scripts are parsed as inert data and are never executed during import.
- Firmware analysis is offline and resource-limited; extracted binaries are never executed on the host.
- Raw network replay is lab-only, disabled by default, and rejects production interfaces.
- Secrets, authenticated URLs and private keys are redacted from console output and artifacts by default.

---

## 9. Default locations and exit codes

| Path | Purpose |
| --- | --- |
| `.kamkatz-inventory/` | Asset inventory |
| `.kamkatz-capture/` | Capture jobs, manifests and artifacts |
| `.kamkatz-evidence/` | Evidence store |
| `.kamkatz-data/` | Installed data packs |
| `.kamkatz-msf/` | Metasploit catalogue and audit |
| `kamkatz-out/` | Console artifacts (screenshots, resource profile) |

Exit codes: `0` success, `1` runtime/validation failure, `2` bad arguments or refused operation.
