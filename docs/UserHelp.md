# KamKatz User Help

Complete command and argument reference for the KamKatz CLI.

KamKatz is an authorized security assessment framework for IP cameras, NVRs and DVRs. Use it only against systems you own or have explicit written permission to test.

```
kamkatz [targets ...] [options]
kamkatz <command> [subcommand] [arguments] [options]
```

Every command also supports `-h` / `--help`.

---

## Contents

1. [Conventions](#1-conventions)
2. [Targets and scan options](#2-targets-and-scan-options)
3. [Scan modes: scan, assess, discover, inspect](#3-scan-modes)
4. [Planning and scope: plan, targets, scope, profile](#4-planning-and-scope)
5. [Knowledge and adapters: checks, protocols, vendors, vuln](#5-knowledge-and-adapters)
6. [Artifact import: templates, nse, poc](#6-artifact-import)
7. [Camera and media: camera, capture, traffic, replay, playback](#7-camera-and-media)
8. [Assets, runs and evidence: assets, inventory, report, evidence, suppress](#8-assets-runs-and-evidence)
9. [Bundles: export, import](#9-bundles)
10. [Firmware](#10-firmware)
11. [Metasploit and integrations](#11-metasploit-and-integrations)
12. [Operations: data, release, config, doctor, version, completion, tui](#12-operations)
13. [Default locations](#13-default-locations)
14. [Exit codes](#14-exit-codes)

---

## 1. Conventions

- **Optional arguments** are shown in `[brackets]`; alternatives in `{braces}`.
- **Repeatable options** can appear more than once (for example `--snmp-community`, `--asset`, `--protocol`).
- **Machine-readable output**: many commands accept `--json`. Where a command uses `--json` internally for another purpose, the help text says so.
- **Defaults** are the ones compiled into this build.
- Paths are relative to the current working directory unless absolute.
- KamKatz never downloads anything on its own. Network access only happens during a scan, an opt-in enrichment (`--enrich-nvd`, `--enrich-kev`), a capture, or an explicitly approved replay/emulation.

---

## 2. Targets and scan options

These options belong to the top-level parser and therefore apply to `scan`, `assess`, `discover`, `inspect` and the bare `kamkatz <targets>` form.

### 2.1 Targets

| Argument | Meaning |
| --- | --- |
| `targets ...` | One or more targets: IP, CIDR, range (`10.0.0.1-50`), hostname or URL |
| `-f FILE`, `--file FILE` | Read one target per line from a file |

### 2.2 Modes

| Option | Meaning |
| --- | --- |
| `--exploits` | List the exploit catalogue |
| `--vendors` | List the fingerprint database |
| `--adapters` | List the vendor protocol adapters |
| `--templates` | List the template library |
| `--checks` | List verification modules and the vulnerability catalogue |
| `--enrich-nvd` | Enrich the `--checks` catalogue from NVD (network, opt-in) |
| `--enrich-kev` | Enrich the `--checks` catalogue from CISA KEV (network, opt-in) |
| `--expand` | Expand targets and print them without scanning |

### 2.3 Discovery

| Option | Default | Meaning |
| --- | --- | --- |
| `--profile {quick,standard,full,wide}` | `quick` | Port profile: quick 10, standard 131, full 202, wide 536 ports |
| `-p PORTS`, `--ports PORTS` | profile | Explicit ports, e.g. `80,443,8000-8100` |
| `--shallow` | off | Skip vendor path probing during fingerprinting (faster, rougher) |
| `--screenshots` | off | Capture the web interface of every device found |
| `--screenshot-timeout SEC` | `12` | Per-page screenshot timeout |
| `--geoip` | off | Geolocation / ASN lookup for public targets |
| `--geoip-url URL` | none | Geolocation provider URL template containing `{ip}` |

### 2.4 Exploitation and verification

| Option | Default | Meaning |
| --- | --- | --- |
| `--exploit` | off | Allow state-changing verification (command execution, file writes) |
| `--only IDS` | all | Comma-separated exploit ids to run exclusively |
| `--skip IDS` | none | Comma-separated exploit ids to skip |
| `--no-checks` | checks on | Skip the built-in verification modules |
| `--no-templates` | templates on | Skip the template stage |
| `--creds`, `--credentials` | off | Enable default-credential testing |
| `--no-creds` | off | Disable default-credential testing (compatibility flag) |
| `--no-streams` | streams on | Skip media discovery |
| `--snmp-community COMMUNITY` | none | SNMP community for read-only inventory (repeatable) |
| `--no-logins` | logins on | Skip login-surface enumeration |
| `--no-onvif` | ONVIF on | Skip ONVIF probing |
| `--onvif` | on | Force ONVIF probing (overrides `--no-onvif`) |
| `--cred-attempts N` | `8` | Credential pairs per surface, kept low to avoid lockouts |
| `--cred-delay SEC` | `0.3` | Delay between credential attempts |
| `--template-dir DIR` | none | Load extra templates from a directory (repeatable) |

### 2.5 Pacing

| Option | Default | Meaning |
| --- | --- | --- |
| `-c N`, `--concurrency N` | `300` | Socket concurrency |
| `--hosts-at-once N` | `16` | Hosts assessed in parallel |
| `-t SEC`, `--timeout SEC` | `4.0` | Read timeout |
| `--connect-timeout SEC` | `2.0` | Connect timeout |
| `--rate-delay SEC` | `0.0` | Delay between requests per host, for fragile devices |
| `--retries N` | `0` | HTTP retries |
| `--proxy URL` | none | HTTP proxy, e.g. `http://127.0.0.1:8080` |

### 2.6 Output

| Option | Default | Meaning |
| --- | --- | --- |
| `-o DIR`, `--out DIR` | `kamkatz-out` | Report directory |
| `--format LIST` | `json,md,html` | Report formats: `json,csv,md,html` |
| `--min-severity LEVEL` | `info` | Drop findings below `info`, `low`, `medium`, `high` or `critical` |
| `--label TEXT` | none | Label for this run |
| `--operator NAME` | none | Operator name recorded in the report |
| `-q`, `--quiet` | off | Only print the summary |
| `--no-banner` | off | Suppress the banner |
| `--profile-resources` | off | Record RSS / file-descriptor / task samples to `resource-profile.json` |

### 2.7 Scope and safety

| Option | Meaning |
| --- | --- |
| `--scope FILE` | YAML scope file enforcing targets, ports, action classes, time window, request budget and rate |
| `--config FILE` | Operator configuration file providing defaults (default `./kamkatz.toml`) |
| `--dry-run` | Validate scope and targets, print the plan, perform no network activity |

### 2.8 Other top-level options

| Option | Meaning |
| --- | --- |
| `--vendor VENDOR` | Filter `--exploits` by vendor |
| `--cve CVE` | Filter `--exploits` by CVE |
| `--details` | Include descriptions in `--exploits` |
| `--tui` | Launch the keyboard-first TUI |
| `--version` | Print `kamkatz <version>` |

---

## 3. Scan modes

### 3.1 `kamkatz scan` / bare targets

```
kamkatz scan [targets ...] [options]
kamkatz [targets ...] [options]
```

Full assessment pipeline: port discovery, fingerprinting, verification checks, templates, stream discovery, login surfaces, ONVIF and optional credential testing. It writes a run record plus reports in the requested formats and returns `1` when critical or high findings were recorded.

`assess` uses the same pipeline but is explicitly non-destructive:

```
kamkatz assess [targets ...] [options]
```

`assess` forces credential testing and state-changing verification off (`--creds` and `--exploit` are ignored).

### 3.2 `kamkatz discover`

```
kamkatz discover [targets ...] [options]
```

Runs the full recon pipeline (checks, templates, streams, login discovery, ONVIF), then enriches with SSDP/UPnP, mDNS, SNMP, vendor adapters and media/login correlation. Prints a JSON recon-integration summary in addition to the normal report.

### 3.3 `kamkatz inspect`

```
kamkatz inspect <target> [--dry-run]
```

Focused single-target recon summary. `--dry-run` only validates and prints the target. For a complete single-host assessment use `kamkatz discover <target>`.

---

## 4. Planning and scope

### 4.1 `kamkatz plan`

```
kamkatz plan [targets ...] [-f FILE] [--profile PROFILE] [--scope FILE]
```

Dry-run of the scan plan. It validates targets and scope and prints the host plan without opening a socket. Same target syntax as a scan.

| Argument | Meaning |
| --- | --- |
| `targets ...` | Targets to plan |
| `-f FILE`, `--file FILE` | Target list file |
| `--profile PROFILE` | Port profile to plan |
| `--scope FILE` | Scope YAML file |

### 4.2 `kamkatz targets`

```
kamkatz targets expand [targets ...] [-f FILE]
kamkatz targets validate [targets ...] [-f FILE]
```

| Subcommand | Meaning |
| --- | --- |
| `expand` | Print every host a target list expands to |
| `validate` | Check that a target list parses and print the host count |

### 4.3 `kamkatz scope`

```
kamkatz scope validate FILE
kamkatz scope explain FILE
```

| Subcommand | Meaning |
| --- | --- |
| `validate` | Validate a scope/policy YAML file |
| `explain` | Explain what the file permits |

### 4.4 `kamkatz profile`

```
kamkatz profile list
kamkatz profile show NAME
kamkatz profile validate FILE
kamkatz profile explain FILE
```

| Subcommand | Meaning |
| --- | --- |
| `list` | List port profiles and policy classes |
| `show NAME` | Show one port profile or policy class |
| `validate FILE` | Validate a scope/policy YAML file |
| `explain FILE` | Explain what a scope/policy YAML file permits |

Port profiles: `quick` (10), `standard` (131), `full` (202), `wide` (536). Policy classes: `PASSIVE`, `SAFE_READ_ONLY`, `AUTHENTICATED_READ_ONLY`, `EXTERNAL_NETWORK`, `INTRUSIVE_STATE_CHANGE`.

---

## 5. Knowledge and adapters

### 5.1 `kamkatz checks`

```
kamkatz checks list
kamkatz checks show CHECK_ID
kamkatz checks search TEXT
kamkatz checks run CHECK_ID TARGETS... [--dry-run]
```

| Subcommand | Meaning |
| --- | --- |
| `list` | List every registered verification module |
| `show CHECK_ID` | Show one module and the exploits it proves |
| `search TEXT` | Search modules by id or description |
| `run CHECK_ID TARGETS...` | Run one check against targets through the scan engine; `--dry-run` prints the plan only |

### 5.2 `kamkatz protocols`

```
kamkatz protocols list
kamkatz protocols show PROTOCOL_ID
kamkatz protocols doctor
```

| Subcommand | Meaning |
| --- | --- |
| `list` | List vendor adapters and recon protocol modules |
| `show PROTOCOL_ID` | Show one adapter contract |
| `doctor` | Check optional protocol tooling availability |

### 5.3 `kamkatz vendors`

```
kamkatz vendors list
kamkatz vendors show PROFILE_ID
kamkatz vendors coverage [--matrix] [--json]
kamkatz vendors validate FILE
```

| Subcommand | Meaning |
| --- | --- |
| `list` | List vendor/OEM profile documents |
| `show PROFILE_ID` | Show a profile by id, canonical name or alias |
| `coverage` | Tested-model/firmware coverage matrix; `--matrix` prints the cross-vendor matrix, `--json` emits JSON |
| `validate FILE` | Validate a vendor/OEM profile YAML file |

### 5.4 `kamkatz vuln`

```
kamkatz vuln list [filters]
kamkatz vuln show ENTRY_ID [--json]
kamkatz vuln search TEXT [filters]
```

Filters: `--vendor KEYWORD`, `--cve CVE`, `--severity {info,low,medium,high,critical}`, `--product PATTERN`, `--json`.

| Subcommand | Meaning |
| --- | --- |
| `list` | List every knowledge-base entry (optionally filtered) |
| `show ENTRY_ID` | Show one entry by id |
| `search TEXT` | Search id, title, description and CVE text, then apply filters |

---

## 6. Artifact import

All three families treat imported artifacts as **data**. Nothing is executed during import, indexing or validation.

### 6.1 `kamkatz templates`

```
kamkatz templates import PATH [--index FILE] [--json]
kamkatz templates translate TEMPLATE_ID [--index FILE] [--json]
kamkatz templates validate [PATH] [--json]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `PATH` | bundled library for `validate` | Template file or directory |
| `--index FILE` | `.kamkatz-templates/nuclei-index.json` | Metadata index file |
| `TEMPLATE_ID` | - | Template id recorded by `templates import` |
| `--json` | off | Machine-readable output |

### 6.2 `kamkatz nse`

```
kamkatz nse index --path PATH [--index FILE] [--json]
kamkatz nse list [--index FILE] [--category PROFILE] [--json]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--path PATH` | required | NSE script file or scripts directory (Lua is never run) |
| `--index FILE` | `.kamkatz-nse/index.json` | Metadata index file |
| `--category PROFILE` | all | Only scripts approved for `safe`, `default` or `vuln` |
| `--json` | off | Machine-readable output |

### 6.3 `kamkatz poc`

```
kamkatz poc import PATH [--store DIR] [--revision REV] [--json]
kamkatz poc list [filters] [--store DIR] [--json]
kamkatz poc inspect ARTIFACT_ID [--store DIR] [--json]
kamkatz poc validate ARTIFACT_ID [--store DIR] [--json]
kamkatz poc execute-preview ARTIFACT_ID [--artifact FILE] [--store DIR] [--policy FILE]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--store DIR` | `.kamkatz-poc` | Artifact store directory |
| `--revision REV` | none | Commit/tag of the imported source |
| `--status STATUS` | all | Trust-status filter, e.g. `review-required`, `untrusted-executable` |
| `--cve CVE` | all | CVE substring filter |
| `--vendor NAME` | all | Vendor/brand substring filter |
| `--language LANG` | all | Language filter |
| `--text TEXT` | all | Free-text filter over the manifest |
| `--artifact FILE` | `.kamkatz-poc/artifacts.json` | Artifact metadata JSON for `execute-preview` |
| `--policy FILE` | built-in restrictive policy | Execution policy JSON |

`ARTIFACT_ID` may be a full id, a CVE or a unique substring. `execute-preview` only prints the sandboxed command a future executor would use; it never runs anything.

---

## 7. Camera and media

### 7.1 `kamkatz camera` - live view, snapshots, hardware controls, PTZ

```
kamkatz camera streams ASSET
kamkatz camera view ASSET [--backend BACKEND] [--profile {main,sub,auto}]
kamkatz camera snapshot ASSET --output FILE
kamkatz camera capabilities ASSET [--output FILE] [--scope FILE]
kamkatz camera controls read ASSET [--output FILE] [--scope FILE]
kamkatz camera controls set ASSET --control ID --value VALUE [--confirm] [--timeout SEC] [--output FILE] [--scope FILE]
kamkatz camera controls snapshot ASSET --output FILE [--scope FILE]
kamkatz camera controls restore ASSET --snapshot FILE [--confirm] [--timeout SEC] [--output FILE] [--scope FILE]
kamkatz camera ptz status ASSET [--output FILE] [--scope FILE]
kamkatz camera ptz presets ASSET [--output FILE] [--scope FILE]
kamkatz camera ptz move ASSET --direction DIR [--duration DUR] [--speed S] [--confirm] [--output FILE] [--scope FILE]
kamkatz camera ptz stop ASSET [--output FILE] [--scope FILE]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `ASSET` | required | Asset id or host |
| `--backend` | `auto` | `auto`, `vlc`, `embedded` or `snapshot` |
| `--profile` | `main` | Stream profile to negotiate: `main`, `sub`, `auto` |
| `--output FILE` | none | Write the result as JSON |
| `--scope FILE` | none | Scope YAML authorizing the asset and action class. Required for state-changing operations |
| `--control ID` | required | Canonical capability id |
| `--value VALUE` | required | Requested value |
| `--confirm` | off | Explicit confirmation; required for `controls set`, `controls restore` and `ptz move` |
| `--timeout SEC` | module default | Bounded operation timeout |
| `--snapshot FILE` | required for restore | Snapshot JSON to restore |
| `--direction DIR` | required | `left`, `right`, `up`, `down`, `zoom-in` or `zoom-out` |
| `--duration DUR` | `1s` | Bounded duration (`1s`, `500ms`, ...), maximum 30 seconds |
| `--speed S` | `0.5` | Normalized speed in (0, 1] |

Read-only commands run without a scope file with an explicit note. State-changing commands fail closed without `--confirm` and an authorizing scope.

### 7.2 `kamkatz capture` - bounded PCAPNG capture

```
kamkatz capture interfaces
kamkatz capture preflight [LIVE OPTIONS]
kamkatz capture start [LIVE OPTIONS]
kamkatz capture status CAPTURE_ID [--root DIR]
kamkatz capture stop CAPTURE_ID [--root DIR]
kamkatz capture list [--root DIR]
kamkatz capture import PATH [--asset-id ID] [--root DIR]
kamkatz capture inspect PATH
kamkatz capture media CAPTURE [--stream ID] [--output FILE] [--json]
```

Live options for `preflight` and `start`:

| Option | Meaning |
| --- | --- |
| `target` | Optional asset address, subnet or asset id |
| `--interface`, `-i` | Interface name or stable id |
| `--duration` | Capture duration, e.g. `30s`, `5m`, `1h` |
| `--output`, `-o` | Output file, or a directory with `--ring-buffer` |
| `--ring-buffer` | Rotate capture segments |
| `--max-size` | Total size limit (e.g. `500MB`) |
| `--max-packets` | Packet-count limit |
| `--snaplen` | Snap length (`0` = full packet) |
| `--buffer-size` | Kernel buffer size |
| `--ring-files` | Ring segment count |
| `--filter` | Explicit BPF capture filter |
| `--asset ADDRESS` | Asset address selector (repeatable) |
| `--asset-id ID` | Asset id selector (repeatable) |
| `--mac MAC` | MAC selector (repeatable) |
| `--subnet CIDR` | Subnet selector (repeatable) |
| `--protocol NAME` | Protocol selector (repeatable) |
| `--port PORT` | Port selector (repeatable) |
| `--source-type` | `interface`, `span`, `tap` or `lab-bridge` (default `interface`) |
| `--backend` | Capture backend name (default auto) |
| `--scope FILE` | Scope YAML file |
| `--root DIR` | Capture store root (default `.kamkatz-capture`) |

`capture media` reconstructs H.264/H.265 RTP into Annex B and MPEG-TS artifacts linked to the source capture. `--stream` limits it to one media stream; `--output` names the artifact for a single stream.

### 7.3 `kamkatz traffic` - offline capture analysis

```
kamkatz traffic {conversations|protocols|streams|rtp|findings} CAPTURE [options]
```

| Option | Default | Meaning |
| --- | --- | --- |
| `CAPTURE` | required | PCAP or PCAPNG file |
| `--json` | off | Machine-readable output |
| `--protocol ID` | all | Only run this parser id (repeatable; e.g. `rtsp`, `sdp`, `rtp`, `dns`) |
| `--conversation SPEC` | all | Only analyze flows involving `ADDR[:PORT][,ADDR[:PORT]]` |
| `--from TS` | start | Only packets at or after this capture timestamp |
| `--to TS` | end | Only packets at or before this capture timestamp |
| `--limit N` | `50` | Maximum rows to print |

Views: `conversations` (reconstructed conversations), `protocols` (protocol observations), `streams` (media stream records), `rtp` (RTP/RTCP detail), `findings` (camera-specific findings). Nothing is captured or transmitted.

### 7.4 `kamkatz replay`

```
kamkatz replay inspect CAPTURE
kamkatz replay offline CAPTURE [--speed RATE] [--from TS] [--to TS] [--conversation SPEC] [--protocol ID] [--json-out FILE] [--root DIR]
kamkatz replay compare CAPTURE --against ID_OR_FILE [--speed RATE] [--root DIR]
kamkatz replay semantic --target ADDRESS --protocol NAME --operation NAME [options]
kamkatz replay network COMMAND ...
```

Flat commands:

| Command | Meaning |
| --- | --- |
| `inspect CAPTURE` | Summarize a capture: hash, size, packet count, link types, destinations |
| `offline CAPTURE` | Re-run analysis without transmitting. `--speed` pacing (e.g. `0.5x`, `4x`), time/conversation/protocol selectors, `--json-out` result file |
| `compare CAPTURE --against ID_OR_FILE` | Diff a capture against a prior replay id or result JSON |
| `semantic ...` | Send a typed transaction to an approved simulator/test target |

`semantic` options:

| Option | Meaning |
| --- | --- |
| `--target ADDRESS` | Required target address |
| `--protocol NAME` | Required protocol |
| `--operation NAME` | Required operation |
| `--request-type TYPE` | Request element name (default derived from the operation) |
| `--response-type TYPE` | Response element name (default derived from the operation) |
| `--version VERSION` | Supported version (repeatable; default `1.0`) |
| `--approved-field NAME` | Field allowlist (repeatable) |
| `--field NAME=DISPOSITION[:VALUE]` | Field disposition: `retained`, `normalized` or `regenerated`, e.g. `Manufacturer=retained:Acme` or `SessionID=regenerated` |
| `--port PORT` | Target port |
| `--credential-ref REF` | Credential reference |
| `--scope FILE` | Scope YAML file |
| `--simulator` | Use the deterministic in-process simulator |

`replay network` is raw packet replay for an isolated lab. It is disabled by default and split into:

```
kamkatz replay network profiles [--root DIR]
kamkatz replay network validate CAPTURE --profile LAB_ID [--manifest FILE] [--expected-hash SHA256] [--root DIR]
kamkatz replay network plan CAPTURE --profile LAB_ID [--manifest FILE] [--expected-hash SHA256] [--root DIR]
kamkatz replay network run CAPTURE --profile LAB_ID --confirm-isolated-lab --confirm [--operator NAME] [--manifest FILE] [--expected-hash SHA256] [--root DIR]
kamkatz replay network status JOB_ID [--root DIR]
kamkatz replay network stop JOB_ID [--root DIR]
kamkatz replay network report JOB_ID [--root DIR]
```

`run` requires both confirmation flags. `--manifest` or `--expected-hash` binds the replay to one verified capture.

### 7.5 `kamkatz playback`

```
kamkatz playback FILE
```

Play a recorded media file through VLC or the embedded backend.

---

## 8. Assets, runs and evidence

### 8.1 `kamkatz assets`

```
kamkatz assets [--dir DIR] list [--dry-run]
kamkatz assets [--dir DIR] show ASSET_ID [--dry-run]
kamkatz assets traffic-history ASSET [--root DIR] [--limit N] [--json]
kamkatz assets traffic-diff ASSET FROM_CAPTURE TO_CAPTURE [--root DIR] [--json]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--dir DIR` | `.kamkatz-inventory` | Inventory directory |
| `--root DIR` | `.kamkatz-traffic` | Traffic history directory |
| `--limit N` | `50` | Maximum records to show, newest kept |

### 8.2 `kamkatz inventory`

```
kamkatz inventory [--dir DIR] list [--dry-run]
kamkatz inventory [--dir DIR] show ASSET_ID [--dry-run]
kamkatz inventory diff RUN_A RUN_B [--json] [--markdown] [--record] [--history FILE]
kamkatz inventory history ASSET_ID [--history FILE] [--json]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--dir DIR` | `.kamkatz-inventory` | Inventory directory |
| `RUN_A`, `RUN_B` | required | Run report files or run directories |
| `--json` | off | Machine-readable diff/timeline |
| `--markdown` | off | Render the diff as Markdown |
| `--record` | off | Append both runs to the asset history |
| `--history FILE` | `.kamkatz-history/asset_history.json` | Asset history file |

### 8.3 `kamkatz report`

```
kamkatz report diff RUN_A RUN_B [--json]
kamkatz report list [--dir DIR] [--json]
kamkatz report show RUN_ID [--dir DIR]
kamkatz report export RUN_ID [--format LIST] [-o DIR] [--dir DIR]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--dir DIR` | `.kamkatz-runs` | Run store |
| `--format LIST` | `json,md` | Comma-separated formats: `json,md,csv,html` |
| `-o DIR`, `--out DIR` | `.kamkatz-reports` | Output directory for `export` |

### 8.4 `kamkatz evidence`

```
kamkatz evidence list [--dir DIR] [--run RUN_ID] [--json]
kamkatz evidence show EVIDENCE_ID [--dir DIR]
kamkatz evidence verify EVIDENCE_ID [--dir DIR]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--dir DIR` | `.kamkatz-evidence` | Evidence store |
| `--run RUN_ID` | all | Only artifacts from this run |
| `EVIDENCE_ID` | required | Evidence record id |

`verify` re-hashes the artifact and compares it with its stored SHA-256.

### 8.5 `kamkatz suppress`

```
kamkatz suppress [--registry FILE] add FINDING_KEY --reason TEXT --expires DAYS [--operator NAME] [--scope ID] [--not-accepted-risk]
kamkatz suppress [--registry FILE] list [--active | --expired] [--json]
kamkatz suppress [--registry FILE] remove SUPPRESSION_ID
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--registry FILE` | `.kamkatz-suppressions.json` | Suppression registry |
| `FINDING_KEY` | required | `host/port/cve/source` |
| `--reason TEXT` | required | Why the risk is accepted |
| `--expires DAYS` | required | Expiry in days |
| `--operator NAME` | current user | Who accepted the risk |
| `--scope ID` | none | Engagement scope id |
| `--not-accepted-risk` | off | Mark as suppressed/false-positive instead of accepted-risk |

---

## 9. Bundles

### 9.1 `kamkatz export`

```
kamkatz export bundle --out FILE [--run PATH ...] [--inventory DIR] [--suppressions FILE] [--evidence FILE] [--schema-version N]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--out FILE` | required | Bundle file to write |
| `--run PATH` | none | Run report file or directory (repeatable) |
| `--inventory DIR` | `.kamkatz-inventory` | Asset inventory directory |
| `--suppressions FILE` | `.kamkatz-suppressions.json` | Suppression registry |
| `--evidence FILE` | none | Evidence manifest JSON |
| `--schema-version N` | current | Bundle schema version |

### 9.2 `kamkatz import`

```
kamkatz import bundle FILE [--to-version N] [--out DIR] [--json]
```

| Argument | Meaning |
| --- | --- |
| `FILE` | Bundle file to import |
| `--to-version N` | Migrate every document to this schema version |
| `--out DIR` | Materialize the bundle into this directory |
| `--json` | Machine-readable summary |

---

## 10. Firmware

`kamkatz firmware` is an offline analysis workspace. Firmware is untrusted input and is never executed. Emulation only runs through an isolated, resource-limited external tool (FirmAE).

```
kamkatz firmware emulate FILE [--arch ARCH] [--out DIR] [--timeout SEC] [--memory-mb MB] [--json]
kamkatz firmware secrets TARGET [--store DIR] [--show-hashes] [--json]
kamkatz firmware correlate ANALYSIS_ID --asset ASSET_ID [--store DIR] [--inventory DIR] [--json]
kamkatz firmware handoff TARGET [--ghidra] [--store DIR] [--out DIR] [--json]
kamkatz firmware inspect FILE [--source TEXT] [--max-size MB] [--json]
kamkatz firmware analyze FILE [--out DIR] [--source TEXT] [--profile offline] [--no-extract] [--max-size MB] [--json]
kamkatz firmware tools [--json]
kamkatz firmware report ANALYSIS_ID [--out DIR] [--json]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--store DIR` | `.kamkatz-firmware` | Firmware store |
| `--out DIR` | `.kamkatz-firmware` | Workspace or output directory |
| `--arch ARCH` | probe the image | Emulation architecture (FirmAE-supported set) |
| `--timeout SEC` | `900` | Emulation wall-clock limit |
| `--memory-mb MB` | `4096` | Address-space limit for the emulator process tree |
| `--source TEXT` | none | Operator URL/path the image came from |
| `--max-size MB` | `512` | Artifact size cap |
| `--profile` | `offline` | Analysis profile; only `offline` is supported |
| `--no-extract` | off | Hash and inventory only; skip binwalk extraction |
| `--show-hashes` | off | Include each secret's SHA-256; values stay redacted |
| `--ghidra` | off | Print Ghidra handoff metadata (project path suggestion + SHA-256); Ghidra is never invoked |

`emulate`, `secrets`, `correlate`, `handoff`, `inspect`, `analyze`, `tools` and `report` are the subcommands. `correlate` matches exact evidence only.

---

## 11. Metasploit and integrations

### 11.1 `kamkatz msf`

```
kamkatz msf status [--path DIR] [--rpc-url URL]
kamkatz msf index [--path DIR] [--catalogue FILE] [--min-relevance SCORE] [--force]
kamkatz msf search [filters]
kamkatz msf info MODULE [--catalogue FILE] [--json]
kamkatz msf map --asset ASSET [--inventory-dir DIR] [--catalogue FILE] [--all] [--json]
kamkatz msf check MODULE --target ASSET [--inventory-dir DIR] [--catalogue FILE] [--option K=V] [RPC OPTIONS]
kamkatz msf run MODULE --target ASSET [--inventory-dir DIR] [--catalogue FILE] [--option K=V] [--confirm-impact] [--dry-run] [RPC OPTIONS]
```

`search` filters: `--vendor`, `--cve`, `--protocol`, `--service`, `--port`, `--platform`, `--rank`, `--check-supported` / `--no-check`, `--type {auxiliary,exploit}`, `--text`, `--limit N` (default 50), `--json`.

RPC options for `check` and `run`: `--scope FILE`, `--rpc-host` (default `127.0.0.1`), `--rpc-port` (default `55553`), `--rpc-tls`, `--allow-remote-rpc`, `--rpc-secret-file FILE`, `--rpc-credential REF`, `--operator NAME`, `--run-id ID`, `--audit-log FILE` (default `.kamkatz-msf/audit.jsonl`).

The RPC token is never accepted on the command line: use a `0600` secret file or an OS-keychain credential reference. `check` runs `module.check` only. `run` is intrusive, needs `--confirm-impact` plus an interactive confirmation, and is recorded in the append-only audit log. `--dry-run` prints the impact preview and stops.

### 11.2 `kamkatz integrations`

```
kamkatz integrations list
kamkatz integrations doctor [--path DIR] [--json]
```

---

## 12. Operations

### 12.1 `kamkatz data`

```
kamkatz data list [--store DIR] [--json]
kamkatz data validate PATH [--json]
kamkatz data update PATH [--offline] [--require-signed] [--key-file FILE] [--env NAME] [--store DIR] [--json]
kamkatz data rollback PACK_ID [--store DIR] [--json]
kamkatz data sign PATH --key-id ID [--key-file FILE] [--env NAME] [--json]
kamkatz data verify PATH [--key-file FILE] [--env NAME] [--json]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--store DIR` | `.kamkatz-data` | Data pack store |
| `--offline` | off | Declare offline operation (updates never use the network) |
| `--require-signed` | off | Refuse a bundle whose HMAC signature does not verify |
| `--key-file FILE` | none | File containing the HMAC key |
| `--env NAME` | `KAMKATZ_DATA_HMAC_KEY` | Environment variable holding the HMAC key |
| `--key-id ID` | required for `sign` | Operator-facing key name, never the key |

The HMAC key is never passed as an argument.

### 12.2 `kamkatz release`

```
kamkatz release check [--root DIR] [--json]
kamkatz release notes [--path FILE]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--root DIR` | this checkout | Repository root |
| `--path FILE` | `RELEASE_NOTES.md` | Release notes file |

### 12.3 `kamkatz config`

```
kamkatz config show [--file FILE]
kamkatz config init [--file FILE] [--force]
kamkatz config validate [FILE]
```

| Argument | Default | Meaning |
| --- | --- | --- |
| `--file FILE` | `./kamkatz.toml` | Configuration file |
| `--force` | off | Overwrite an existing file on `init` |
| `FILE` | `kamkatz.toml` | File to validate |

Configuration provides defaults only; explicit command-line flags always win.

### 12.4 `kamkatz doctor`

```
kamkatz doctor [--json]
```

Reports platform support, required runtime libraries and optional external tools.

### 12.5 `kamkatz version`

```
kamkatz version [--json]
```

### 12.6 `kamkatz completion`

```
kamkatz completion {bash|zsh|fish}
```

Prints a shell completion script generated from the argparse parsers.

### 12.7 TUI

```
kamkatz tui
kamkatz --tui
```

Keyboard-first terminal UI. It accepts the same target list, `--profile`, `--concurrency` and `--out` options as a scan.

---

## 13. Default locations

| Path | Used by |
| --- | --- |
| `kamkatz-out/` | Scan reports |
| `.kamkatz-inventory/` | Asset inventory (`assets`, `inventory`, `msf`, `firmware correlate`) |
| `.kamkatz-runs/` | Immutable run store (`report`) |
| `.kamkatz-reports/` | `report export` output |
| `.kamkatz-history/asset_history.json` | Asset history |
| `.kamkatz-suppressions.json` | Accepted-risk registry |
| `.kamkatz-evidence/` | Evidence store |
| `.kamkatz-data/` | Installed data packs |
| `.kamkatz-msf/` | Metasploit catalogue and audit log |
| `.kamkatz-templates/` | Nuclei metadata index |
| `.kamkatz-nse/` | NSE metadata index |
| `.kamkatz-poc/` | PoC artifact store |
| `.kamkatz-firmware/` | Firmware workspace |
| `.kamkatz-capture/` | Capture jobs, manifests and PCAPNG artifacts |
| `.kamkatz-replay/` | Replay profiles, jobs, reports and offline results |
| `.kamkatz-traffic/` | Per-asset traffic history |
| `.kamkatz-review/queue.json` | Artifact review queue |

All of these are local. Nothing is uploaded.

---

## 14. Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Findings at or above the configured severity, a failed verification, or an operational error |
| `2` | Usage error, bad target/scope, or a refused unsafe action (e.g. missing `--confirm`) |
| `130` | Interrupted with Ctrl-C |

A scan returns `1` when it records critical or high findings, so it can gate CI. `--min-severity` controls which findings are written to the report.
