# Hayabusa-Inspired Mini EVTX Threat Hunter

A lightweight, SOC-focused Windows EVTX threat hunting CLI written in Python. It parses Windows Security EVTX logs, normalizes events, applies Sigma-style YAML detection rules mapped to MITRE ATT&CK, suppresses common benign noise via an allowlist, and renders color-coded alerts with Rich. It also includes proactive threat-hunting and triage features: Shannon entropy obfuscation detection, automatic Base64 payload decoding, frequency/anomaly stacking, and kill-chain user timeline reconstruction.

## Architecture

- **parser.py** - EVTX ingestion and normalization. Uses python-evtx (log.records() / 
ec.xml()) and xml.etree.ElementTree to extract key fields into normalized dicts: event_id, 	imestamp, computer, channel, 
ecord_id, event_data.
- **llowlist.yml** - Suppression rules for noisy benign events (service accounts, machine accounts, common system processes) evaluated before alerting.
- **
ules/*.yml** - Sigma-style detection rules with case-insensitive equals/contains/endswith/startswith modifiers, ll_of/ny_of/exclude blocks, and optional sliding-window aggregation.
- **engine.py** - DetectionEngine loads rules/allowlist, matches events, maintains stateful sliding-window bursts with collections.deque keyed by (rule_id, group_by_field), and emits structured alert dicts. It also computes Shannon entropy for 4688 command lines, flags high-entropy obfuscation (RULE-4688-ENTROPY, T1027), and auto-decodes Base64 PowerShell payloads (UTF-16LE first, UTF-8 fallback).
- **hunt.py** - Proactive hunting: rare process frequency stacking (4688), suspicious parent-child process chains (4688), logon outlier stacking (4624 Type 3/10), and kill-chain user timeline reconstruction.
- **hunter.py** - CLI entrypoint (rgparse + 
ich) for scanning EVTX files, filtering by severity, showing stats, exporting JSON, running demo, anomaly hunts, and user timelines.

## Installation

```bash
cd ~/evtx-hunter
python3 -m venv .venv
source .venv/bin/activate
pip install python-evtx pyyaml rich pytest
```

## CLI Usage

Scan a real EVTX file with summary statistics:

`ash
source .venv/bin/activate
python3 hunter.py samples/Security.evtx --stats
`

Filter alerts by minimum severity:

`ash
python3 hunter.py samples/Security.evtx --severity high --stats
`

Export matched alerts to JSON:

`ash
python3 hunter.py samples/Security.evtx --json-out alerts.json
`

Run proactive anomaly/frequency stacking hunts (--hunt):

`ash
python3 hunter.py samples/Security.evtx --hunt
python3 hunter.py --demo --hunt
`

Reconstruct a kill-chain user timeline (--trace-user, case-insensitive):

`ash
python3 hunter.py --demo --trace-user svc_backup
`

Run the built-in demo (includes 4625 brute force, 4688 encoded PowerShell with Base64 decoding, 4624 RDP logon, 4698 scheduled task, and a multi-stage svc_backup chain):

`ash
python3 hunter.py --demo --stats
`

### Arguments

| Argument | Description |
|---|---|
| evtx_file | Positional path to .evtx file (required unless --demo) |
| --rules | Rules directory (default: 
ules) |
| --allowlist | Allowlist YAML path (default: llowlist.yml) |
| --severity | Minimum severity filter: low, medium, high, critical |
| --stats | Show Rich summary tables (totals, top Event IDs, severity/tactic breakdown) |
| --json-out | Export matched alerts as clean JSON |
| --demo | Feed realistic simulated attack records through the detection engine |
| --hunt | Proactive anomaly/frequency stacking: rare 4688 processes, suspicious parent-child chains, and 4624 logon outliers (non-allowlisted records) |
| --trace-user | Reconstruct chronological kill-chain timeline for a user (case-insensitive match on TargetUserName/SubjectUserName) |

## Proactive Hunting & Triage

### Shannon Entropy Obfuscation Detection

For Event ID 4688, the engine computes Shannon entropy on CommandLine. If length is > 60 and entropy is > 4.5, it emits RULE-4688-ENTROPY (High, Defense Evasion / T1027) even when no static keyword matches.

### Automatic Base64 Decoding

When an 4688 alert triggers and CommandLine contains Base64 (after -enc/-encodedcommand or a standalone 20+ char token), the engine decodes it (UTF-16LE first, UTF-8 fallback) and appends | Decoded: <plaintext> to the alert detail.

### Anomaly Stacking (--hunt)

Runs frequency/behavioral hunts across non-allowlisted records:

- **Rare Process Executions (4688)**: surfaces NewProcessName values with count <= 2, showing process path, count, user, sample command line.
- **Suspicious Parent-Child Chains (4688)**: flags Office/script/service parents (winword.exe, excel.exe, powerpnt.exe, outlook.exe, mshta.exe, wmiprvse.exe, services.exe) spawning cmd.exe, powershell.exe, pwsh.exe, 
undll32.exe, 
egsvr32.exe, certutil.exe.
- **Logon Outliers (4624)**: stacks (TargetUserName, LogonType, IpAddress) for rare Type 3/10 remote/network logons.

### Kill-Chain Timeline (--trace-user)

Builds a chronological timeline for a user across 4624 (Logon), 4625 (Failed Logon), 4672 (Special Privileges), 4688 (Process Creation), and 4698 (Scheduled Task), rendered as Timestamp | Event ID | Action / Phase | Process / Source IP | Details. The --demo dataset includes a realistic svc_backup chain: brute force -> RDP logon -> admin privileges -> Base64 PowerShell -> scheduled task.

## MITRE ATT&CK Rule Coverage

| Rule ID | Event ID | Title | Tactic | Technique | Severity |
|---|---:|---|---|---|---|
| suspicious_process_4688 | 4688 | Suspicious Process Creation (LOLBins / Encoded Command) | Execution | T1059.001, T1218 | High |
| rute_force_4625 | 4625 | Brute Force Failed Logon Burst (>=5 in 60s) | Credential Access | T1110 | High |
| 
dp_network_logon_4624 | 4624 | RDP / Network Logon Detected | Lateral Movement | T1021.001 | Medium |
| scheduled_task_4698 | 4698 | Suspicious Scheduled Task Created | Persistence | T1053.005 | High |
| RULE-4688-ENTROPY | 4688 | High-Entropy Obfuscated Command (heuristic) | Defense Evasion | T1027 | High |

## Testing

Run the pytest suite:

```bash
source .venv/bin/activate
pytest -v
```

The tests cover XML parsing for 4688/4625/4624/4698, Sigma-style matching (ll_of, ny_of, exclude, endswith, contains, case-insensitivity), allowlist suppression, 4625 sliding-window burst behavior, Shannon entropy/T1027 detection, automatic UTF-16LE Base64 decoding, hunt frequency stacking/parent-child detection, and trace-user timeline reconstruction.

## Screenshots

- `docs/hunter_demo.png` – Demo run showing populated MITRE ATT&CK alert table
- `docs/hunter_stats.png` – Stats view with event/alert breakdown
- `docs/pytest_pass.png` – Passing pytest suite

## Notes

- This project is intended for defensive security analysis and SOC portfolio demonstration.
- Raw local EVTX samples and exported alerts are ignored by `.gitignore` to avoid committing sensitive host logs.
