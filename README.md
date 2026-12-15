# SOC Sentinel

**Turn raw logs into prioritised incidents.** SOC Sentinel is a dependency-free Python toolkit that detects attacker behaviour across authentication, process, DNS, web, file and network telemetry, maps every alert to MITRE ATT&CK, and correlates related alerts into scored incidents with a kill-chain view and response guidance.

![CI](../../actions/workflows/ci.yml/badge.svg)

> Add a screenshot of `out/report.html` here: `![report](docs/report.png)`

## Why this project

A SOC analyst does not need 400 alerts. They need to know that *one workstation* went from a macro-enabled document to credential theft to domain-wide encryption in 35 minutes. This project demonstrates the full detection-engineering loop:

1. **Detect** with 13 behavioural rules, not just signatures (beacon jitter analysis, Shannon entropy for DGA domains, fan-out logon counting, burst detection).
2. **Map** each rule to an ATT&CK tactic and technique.
3. **Correlate** alerts that share a host, user or IP into one incident using union-find.
4. **Score** by peak severity, kill-chain breadth and alert volume.
5. **Report** as a single offline HTML file with a kill-chain rail per incident.

## Quick start

```bash
git clone https://github.com/<you>/soc-sentinel && cd soc-sentinel
python -m sentinel demo --out out      # needs Python 3.10+, no pip installs
open out/report.html                   # or xdg-open / start
python -m pytest -q                    # optional
```

Expected output:

```
4 incidents written to out/report.html
  INC-001   85  critical  Ransomware intrusion  (5 alerts)
  INC-002   79  high      Server compromise with data exfiltration  (5 alerts)
  INC-003   44  medium    Command-and-control implant  (2 alerts)
  INC-004   37  low       Web application attack  (1 alerts)
```

Analyse your own data (one JSON object per line, see schema below):

```bash
python -m sentinel analyze my_events.jsonl --out out
```

## The demo scenarios

The generator produces about 1,100 benign events plus four staged campaigns (synthetic hosts, RFC 5737 IP ranges):

| Incident | Story |
|---|---|
| Ransomware intrusion | Encoded PowerShell from Word, LSASS access, certutil download, logons to 4 servers in minutes, 140 files renamed to `.locked` |
| Server compromise | SSH brute force, successful login, `sudo -i`, cron persistence that curls a script, 720 MB outbound |
| Command-and-control implant | A 60-second DNS beacon plus six DGA-style domains |
| Web application attack | SQL injection and path traversal probes from a scanner |

## Architecture

```mermaid
flowchart LR
    A[JSONL events] --> B[Detection rules<br/>13 behavioural detections]
    B --> C[Alerts<br/>ATT&CK tactic and technique]
    C --> D[Correlation<br/>union-find on host / user / IP]
    D --> E[Incidents<br/>score, level, kill chain]
    E --> F[report.html]
    C --> G[alerts.json]
```

## Detection catalogue

| ID | Detection | Tactic | Technique | Logic |
|---|---|---|---|---|
| SOC-001 | Credential brute force | Credential Access | T1110 | 8+ failures from one IP in 5 min |
| SOC-002 | Success after brute force | Initial Access | T1078 | Successful login from an IP with 8+ recent failures |
| SOC-003 | Encoded PowerShell | Execution | T1059.001 | `-enc` with a long base64 argument |
| SOC-004 | LSASS access | Credential Access | T1003.001 | Non-allowlisted process opens `lsass.exe` |
| SOC-005 | Sudo root shell | Privilege Escalation | T1548.003 | `sudo -i`, `sudo su`, `sudo -s` |
| SOC-006 | Cron persistence | Persistence | T1053.003 | Crontab edit that fetches remote code |
| SOC-007 | LOLBin download | Command and Control | T1105 | `certutil -urlcache`, `bitsadmin /transfer` |
| SOC-008 | Lateral movement | Lateral Movement | T1021 | One user and source hitting 4+ hosts in 10 min |
| SOC-009 | Mass encryption | Impact | T1486 | 50+ renames to ransomware extensions in 60 s |
| SOC-010 | Large outbound transfer | Exfiltration | T1041 | 500 MB+ to one destination in 2 h |
| SOC-011 | Web exploitation | Initial Access | T1190 | 5+ injection/traversal requests from one IP |
| SOC-012 | DNS beaconing | Command and Control | T1071.004 | 10+ lookups with interval variation under 15% |
| SOC-013 | DGA domains | Command and Control | T1568.002 | 3+ high-entropy 12+ character labels per host |

## Event schema

```json
{"ts": "2026-12-14T09:00:06Z", "source": "auth", "event": "login_failed",
 "host": "web-01", "user": "root", "src_ip": "203.0.113.66", "service": "ssh"}
```

Required: `ts`, `event`. Common extras: `cmdline`, `image`, `target`, `domain`, `uri`, `ua`, `path`, `dst_ip`, `bytes_out`. See `sentinel/generator.py` for every event type.

## Add your own detection

```python
# sentinel/rules.py
@rule("SOC-014", "Disabled audit logging", "Defense Evasion", "T1562.002", 7,
      "Restore auditd, find who stopped it, review activity since.")
def audit_disabled(events):
    for e in events:
        if e.event == "process_start" and "auditctl -e 0" in e.data.get("cmdline", ""):
            yield (e.ts, e.ts, {f"host:{e.host}"}, "Audit subsystem disabled")
```

Add the new tactic name to `TACTICS` in `models.py` if it is not already listed. Then add a scenario to `generator.py` and a test.

## Roadmap

- Sigma rule import and export
- Parsers for Windows EVTX, Sysmon, Zeek and Linux auditd
- Allowlist and baseline learning per host
- Time-decay on incident scores and cross-day merging
- Enrichment hooks for threat intelligence feeds

## Limitations

Thresholds are tuned for the synthetic data and need baselining against real environments. Union-find correlation can over-merge when a shared service account or jump host appears in unrelated alerts, so treat incidents as a triage aid, not a verdict.

## License

MIT
Shaikh Faizan
