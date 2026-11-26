# Project 1: Network Scanner

A fast, multi-threaded, zero-dependency Python 3 live network scanner built for real-time host discovery, TCP and UDP port scanning, service/banner enumeration, passive OS fingerprinting, and structured security reporting.

## Features

* **Auto-Subnet Detection (`--auto`)**: Automatically detects your active local IPv4 interface and scans its `/24` LAN subnet.
* **Flexible Target Parsing**: Accepts single IPs (`192.168.1.10`), CIDR subnets (`192.168.1.0/24`), dash ranges (`192.168.1.1-50`), hostnames, and comma-separated combinations.
* **Multi-Layer Host Discovery**: Combines ICMP ping, TCP probe fallback (`80`, `443`, `22`, `445`, `3389`), optional Layer-2 ARP broadcasts (`--arp` via Scapy), and `-Pn` for firewalled hosts.
* **Post-Discovery Host Enrichment**: Performs reverse DNS lookup, refreshes the OS ARP/neighbor cache after probing to capture live MAC addresses and hardware vendors (OUI lookup), and estimates OS families from ICMP TTL values.
* **TCP & UDP Service Enumeration**: Scans `top` (34 TCP ports), `common` (74 TCP ports), or custom ranges using `ThreadPoolExecutor`, plus real protocol-aware UDP probes (`--udp` for DNS, NTP, SNMP, SSDP, mDNS), active banner grabbing, and TLS version/cipher inspection.
* **Live Progress & Risk Tagging**: Streams active host discoveries in real time and flags high-risk or cleartext exposures (Telnet, FTP, SNMP, unauthenticated Redis/Docker API, SMB, RDP, MySQL) with remediation notes.
* **Multi-Format Exports**: Outputs structured reports in **JSON**, **CSV**, and **Markdown**.

## Requirements

* **Python 3.9+** (standard library only for ICMP/TCP/UDP/ARP-cache scanning — no `pip install` required).
* Optional: `scapy` + root/administrator privileges only if using `--arp` for active Layer-2 ARP broadcasts.

## Quick Start (Live Traffic)

```bash
# 1. Auto-detect your active LAN subnet and scan live hosts
python3 network_scanner.py --auto

# 2. Scan a specific local subnet with TCP + UDP probes and save reports
python3 network_scanner.py 192.168.1.0/24 --ports top --udp --workers 100 --export-md lan_report.md --export-json lan_report.json

# 3. Scan a single host that blocks ICMP ping across 74 common ports
python3 network_scanner.py 192.168.1.10 -Pn --ports common --timeout 0.8

# 4. Full L2 ARP + TCP + UDP LAN audit (Linux/macOS with sudo + scapy)
sudo python3 network_scanner.py 192.168.1.0/24 --arp --udp --export-csv lan_audit.csv
```

## CLI Options

| Flag | Description | Default |
| :--- | :--- | :--- |
| `targets` | IP, CIDR, range (`a.b.c.1-50`), hostname, or comma-separated list | Required (unless `--auto`) |
| `--auto` | Auto-detect your active local interface and scan its `/24` LAN subnet | `False` |
| `-p`, `--ports` | `top` (34), `common` (74), or custom TCP ports/ranges (e.g. `22,80,8000-8080`) | `top` |
| `--udp` | Also probe common UDP services (53/DNS, 123/NTP, 161/SNMP, 1900/SSDP, 5353/mDNS) | `False` |
| `--udp-ports` | Custom UDP ports/ranges to probe (implies `--udp`) | None |
| `--arp` | Active Layer-2 ARP broadcast discovery via Scapy (requires root/admin + scapy) | `False` |
| `-w`, `--workers` | Maximum concurrent worker threads | `100` |
| `-t`, `--timeout` | Per-probe timeout in seconds | `1.0` |
| `-Pn`, `--skip-ping` | Treat all target hosts as online without ICMP/TCP discovery | `False` |
| `--no-banner` | Skip banner grabbing and TLS metadata inspection | `False` |
| `-q`, `--quiet` | Suppress live phase/progress logs on `stderr` | `False` |
| `--export-json <file>` | Write structured JSON report | None |
| `--export-csv <file>` | Write flat CSV report for spreadsheets/SIEM ingestion | None |
| `--export-md <file>` | Write human-readable Markdown audit report | None |
| `--no-color` | Disable ANSI colors in terminal output | `False` |

## Architecture

1. **Subnet & Target Parser**: Auto-detects the active local interface (`--auto`) or expands CIDR blocks, dash ranges, and hostnames into deduplicated IPv4 lists.
2. **Discovery Pool**: Runs concurrent ICMP ping, TCP fallback probes, and optional L2 ARP broadcasts, then refreshes the OS ARP/neighbor cache to map live MAC addresses and vendors.
3. **Enumeration Pool**: Launches concurrent TCP connect and protocol-aware UDP probes across active hosts, grabs service banners and TLS metadata, and classifies risk severity.
4. **Reporting Engine**: Renders formatted terminal tables and exports JSON, CSV, and Markdown artifacts.

## Authorized Use Disclaimer

This tool is intended strictly for educational use, home labs, and authorized security assessments. Scanning networks or hosts without explicit permission may violate local laws and organizational policies.