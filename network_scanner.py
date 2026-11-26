#!/usr/bin/env python3
"""
Network Scanner — Project 1 (Real-Traffic Live Scanner)
=======================================================
A multi-threaded, zero-dependency Python 3 network discovery and service
enumeration tool built for live LAN/subnet traffic. Systematically scans IP
ranges/CIDRs (or auto-detects the local subnet), discovers active hosts via
ICMP, TCP probes, and optional L2 ARP broadcasts, enumerates open TCP & UDP
services, grabs real banners and TLS metadata, resolves hostnames/MAC vendors,
and exports structured reports (JSON, CSV, Markdown).

Usage Examples:
    python3 network_scanner.py --auto
    python3 network_scanner.py 192.168.1.0/24 --ports top --udp --workers 100
    python3 network_scanner.py 192.168.1.10 -Pn --ports 1-1024 --export-json host.json
    sudo python3 network_scanner.py 192.168.1.0/24 --arp --udp --export-md lan_audit.md

Authorized Use Only:
    Run live scans strictly on networks and hosts you own or have explicit
    written permission to test.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime as dt
import ipaddress
import json
import platform
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Constants & Reference Tables
# ---------------------------------------------------------------------------

VERSION = "1.1.0"

TOP_PORTS: List[int] = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    465, 587, 993, 995, 1433, 1521, 1723, 2049, 2375, 3306, 3389,
    5432, 5900, 6379, 8000, 8080, 8443, 8888, 9000, 9200, 27017,
]

COMMON_PORTS: List[int] = sorted(
    set(
        TOP_PORTS
        + [
            20, 67, 68, 69, 88, 123, 161, 162, 389, 514, 515, 631, 636,
            873, 1080, 1194, 1883, 2082, 2083, 2181, 3000, 3128, 4443,
            5000, 5060, 5601, 5672, 5985, 5986, 6443, 7001, 8008, 8081,
            8088, 8883, 9090, 9092, 10000, 11211, 50000,
        ]
    )
)

DEFAULT_UDP_PORTS: List[int] = [53, 123, 161, 1900, 5353]

SERVICE_MAP: Dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    69: "tftp",
    80: "http",
    88: "kerberos",
    110: "pop3",
    111: "rpcbind",
    123: "ntp",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    465: "smtps",
    514: "syslog",
    587: "submission",
    631: "ipp",
    636: "ldaps",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1194: "openvpn",
    1433: "mssql",
    1521: "oracle",
    1723: "pptp",
    1883: "mqtt",
    1900: "ssdp",
    2049: "nfs",
    2181: "zookeeper",
    2375: "docker-api",
    3000: "http-dev",
    3128: "squid-proxy",
    3306: "mysql",
    3389: "rdp",
    4443: "https-alt",
    5000: "http-alt",
    5060: "sip",
    5353: "mdns",
    5432: "postgresql",
    5601: "kibana",
    5672: "amqp",
    5900: "vnc",
    5985: "winrm-http",
    5986: "winrm-https",
    6379: "redis",
    6443: "kubernetes-api",
    7001: "weblogic",
    8000: "http-alt",
    8008: "http-alt",
    8080: "http-proxy",
    8081: "http-alt",
    8088: "http-alt",
    8443: "https-alt",
    8883: "mqtts",
    8888: "http-alt",
    9000: "sonarqube/php-fpm",
    9090: "prometheus",
    9092: "kafka",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}

RISK_PROFILES: Dict[int, Tuple[str, str]] = {
    21: ("HIGH", "Cleartext FTP; prefer SFTP/FTPS and disable anonymous login."),
    23: ("CRITICAL", "Unencrypted Telnet; disable immediately and migrate to SSH."),
    80: ("LOW", "Unencrypted HTTP; enforce HTTPS redirect and HSTS."),
    135: ("MEDIUM", "Exposed Windows RPC; restrict to trusted internal VLANs."),
    139: ("MEDIUM", "NetBIOS exposed; disable if not required."),
    161: ("HIGH", "SNMP exposed; disable v1/v2c default community strings and use SNMPv3."),
    445: ("HIGH", "SMB exposed; enforce SMBv3 signing and block external access."),
    1433: ("HIGH", "MSSQL exposed; restrict to application subnet only."),
    1900: ("LOW", "SSDP/UPnP active; disable UPnP on untrusted networks."),
    2375: ("CRITICAL", "Unauthenticated Docker API; bind to localhost or enable mTLS."),
    3306: ("HIGH", "MySQL exposed; bind to loopback or private VLAN with TLS."),
    3389: ("HIGH", "RDP exposed; require NLA, MFA, and VPN/bastion access."),
    5432: ("HIGH", "PostgreSQL exposed; restrict via pg_hba.conf and firewall."),
    5900: ("HIGH", "VNC exposed; tunnel over SSH and enforce strong auth."),
    6379: ("CRITICAL", "Redis exposed; enable AUTH/ACL and bind to localhost."),
    9200: ("HIGH", "Elasticsearch HTTP exposed; enforce auth and TLS."),
    11211: ("CRITICAL", "Memcached exposed; bind to internal interface only."),
    27017: ("HIGH", "MongoDB exposed; enforce RBAC auth and private binding."),
}

# Built-in OUI prefix table for real LAN MAC vendor identification
OUI_VENDORS: Dict[str, str] = {
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "08:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU/KVM",
    "00:15:5D": "Microsoft Hyper-V",
    "00:1C:42": "Parallels",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading",
    "E4:5F:01": "Raspberry Pi Trading",
    "24:6F:28": "Espressif (IoT)",
    "30:AE:A4": "Espressif (IoT)",
    "00:1A:2B": "Cisco / Ayecom",
    "00:1B:44": "Dell / SanDisk",
    "18:66:DA": "Dell",
    "A4:BB:6D": "Dell",
    "C8:5B:76": "Lenovo",
    "3C:52:82": "HP",
    "D8:BB:C1": "MSI",
    "70:85:C2": "ASRock",
    "00:1E:67": "Intel Corporate",
    "F0:18:98": "Apple",
    "3C:22:FB": "Apple",
    "A4:83:E7": "Apple",
    "3C:5A:B4": "Google",
    "50:C7:BF": "TP-Link",
    "98:DA:C4": "TP-Link",
    "C0:25:E9": "TP-Link",
    "B0:BE:76": "TP-Link",
    "28:C6:8E": "Netgear",
    "A0:04:60": "Netgear",
    "04:D4:C4": "ASUS",
    "2C:FD:A1": "ASUS",
    "00:E0:4C": "Realtek",
    "B4:2E:99": "Giga-Byte",
    "D0:03:4B": "Samsung",
    "8C:F5:A3": "Samsung",
}

HTTP_PORTS = {80, 3000, 5000, 5601, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090, 9200}
TLS_PORTS = {443, 465, 636, 993, 995, 4443, 5986, 6443, 8443, 8883}


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass
class PortFinding:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = "unknown"
    banner: str = ""
    tls_subject: str = ""
    risk_level: str = "INFO"
    risk_note: str = ""


@dataclass
class HostResult:
    ip: str
    status: str = "up"
    discovery_method: str = "unknown"
    hostname: str = ""
    mac_address: str = ""
    vendor: str = ""
    ttl: Optional[int] = None
    os_hint: str = "Unknown"
    latency_ms: Optional[float] = None
    open_ports: List[PortFinding] = field(default_factory=list)


@dataclass
class ScanReport:
    scanner_version: str
    mode: str
    targets_input: str
    started_at: str
    finished_at: str
    duration_seconds: float
    total_hosts_targeted: int
    active_hosts_count: int
    total_open_ports: int
    ports_scanned_count: int
    hosts: List[HostResult] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Terminal Styling Helpers
# ---------------------------------------------------------------------------

class Colors:
    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled and sys.stdout.isatty()

    def _wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def cyan(self, text: str) -> str:
        return self._wrap("36", text)

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def risk(self, level: str) -> str:
        if level == "CRITICAL":
            return self.red(self.bold(level))
        if level == "HIGH":
            return self.red(level)
        if level == "MEDIUM":
            return self.yellow(level)
        if level == "LOW":
            return self.cyan(level)
        return self.dim(level)


# ---------------------------------------------------------------------------
# Local Network Auto-Detection & Target/Port Parsing
# ---------------------------------------------------------------------------

def detect_local_subnet() -> str:
    """
    Auto-detect the active local IPv4 interface and return its CIDR subnet
    (e.g. '192.168.1.0/24') without sending any packets on the wire.
    """
    local_ip = ""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
    except OSError:
        try:
            local_ip = socket.gethostbyname(socket.gethostname())
        except OSError:
            local_ip = "127.0.0.1"

    # Try to read exact prefix length from OS network configuration on Linux
    if platform.system().lower() == "linux" and local_ip and local_ip != "127.0.0.1":
        try:
            proc = subprocess.run(
                ["ip", "-o", "-f", "inet", "addr", "show"],
                capture_output=True, text=True, timeout=2, check=False,
            )
            if proc.returncode == 0:
                m = re.search(rf"\b{re.escape(local_ip)}/(\d+)\b", proc.stdout)
                if m:
                    prefix = int(m.group(1))
                    # Cap huge prefixes (e.g. /8 or /16) to /24 for safe, fast default LAN scans
                    effective_prefix = max(prefix, 24)
                    net = ipaddress.IPv4Network(f"{local_ip}/{effective_prefix}", strict=False)
                    return str(net)
        except (FileNotFoundError, subprocess.SubprocessError):
            pass

    if local_ip == "127.0.0.1":
        return "127.0.0.1"

    net = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
    return str(net)


def parse_targets(target_spec: str) -> List[str]:
    """
    Parse target specifications into a deduplicated list of IPv4 strings.
    Supports single IP, CIDR, dash ranges, hostnames, and comma-separated lists.
    """
    ips: List[str] = []
    seen = set()

    for raw_token in target_spec.split(","):
        token = raw_token.strip()
        if not token:
            continue

        if "/" in token:
            net = ipaddress.ip_network(token, strict=False)
            candidates = list(net.hosts()) if net.num_addresses > 2 else list(net)
            for addr in candidates:
                s = str(addr)
                if s not in seen:
                    seen.add(s)
                    ips.append(s)
            continue

        if "-" in token and not any(c.isalpha() for c in token):
            start_str, end_str = token.split("-", 1)
            start_ip = ipaddress.IPv4Address(start_str.strip())
            if "." in end_str:
                end_ip = ipaddress.IPv4Address(end_str.strip())
            else:
                prefix = ".".join(start_str.strip().split(".")[:3])
                end_ip = ipaddress.IPv4Address(f"{prefix}.{end_str.strip()}")
            if int(end_ip) < int(start_ip):
                raise ValueError(f"Invalid IP range (end < start): {token}")
            for val in range(int(start_ip), int(end_ip) + 1):
                s = str(ipaddress.IPv4Address(val))
                if s not in seen:
                    seen.add(s)
                    ips.append(s)
            continue

        try:
            addr = ipaddress.ip_address(token)
            s = str(addr)
        except ValueError:
            try:
                s = socket.gethostbyname(token)
            except socket.gaierror as exc:
                raise ValueError(f"Unable to resolve target '{token}': {exc}") from exc

        if s not in seen:
            seen.add(s)
            ips.append(s)

    if not ips:
        raise ValueError("No valid targets parsed.")
    return ips


def parse_ports(port_spec: str) -> List[int]:
    spec = port_spec.strip().lower()
    if spec == "top":
        return list(TOP_PORTS)
    if spec == "common":
        return list(COMMON_PORTS)

    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if not (1 <= lo <= hi <= 65535):
                raise ValueError(f"Invalid port range: {part}")
            ports.update(range(lo, hi + 1))
        else:
            p = int(part)
            if not (1 <= p <= 65535):
                raise ValueError(f"Invalid port number: {part}")
            ports.add(p)

    if not ports:
        raise ValueError("No valid ports specified.")
    return sorted(ports)


# ---------------------------------------------------------------------------
# Host Discovery, Active ARP (optional Scapy), ARP Cache & Fingerprinting
# ---------------------------------------------------------------------------

def infer_os_from_ttl(ttl: Optional[int]) -> str:
    if ttl is None:
        return "Unknown"
    if ttl <= 64:
        return "Linux / Unix / macOS"
    if ttl <= 128:
        return "Windows"
    return "Network Device (Cisco / BSD / Solaris)"


def load_arp_table() -> Dict[str, str]:
    """Read the OS ARP/neighbor cache to map IPv4 -> MAC address."""
    mapping: Dict[str, str] = {}
    commands: List[List[str]] = (
        [["arp", "-a"]]
        if platform.system().lower() == "windows"
        else [["ip", "neigh", "show"], ["arp", "-an"]]
    )

    mac_re = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")
    ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

    for cmd in commands:
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=3, check=False
            )
            if proc.returncode != 0 or not proc.stdout:
                continue
            for line in proc.stdout.splitlines():
                ip_m = ip_re.search(line)
                mac_m = mac_re.search(line)
                if ip_m and mac_m:
                    mac = mac_m.group(0).replace("-", ":").upper()
                    if mac != "FF:FF:FF:FF:FF:FF" and mac != "00:00:00:00:00:00":
                        mapping[ip_m.group(0)] = mac
            if mapping:
                break
        except (FileNotFoundError, subprocess.SubprocessError):
            continue
    return mapping


def arp_broadcast_discover(target_spec: str, timeout: float) -> Dict[str, str]:
    """
    Optional active Layer-2 ARP discovery via Scapy (requires root/admin + scapy).
    Returns {ip: mac} for every responding host on the local Ethernet/Wi-Fi segment.
    """
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore
    except ImportError:
        return {}

    discovered: Dict[str, str] = {}
    for token in target_spec.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=token)
            ans, _ = srp(pkt, timeout=timeout, verbose=False)
            for _, recv in ans:
                discovered[recv.psrc] = recv.hwsrc.upper()
        except PermissionError:
            print("[!] ARP broadcast requires root/administrator privileges; falling back to ICMP/TCP discovery.", file=sys.stderr)
            return {}
        except Exception:
            continue
    return discovered


def lookup_vendor(mac: str) -> str:
    if not mac:
        return ""
    prefix = ":".join(mac.upper().split(":")[:3])
    return OUI_VENDORS.get(prefix, "Unknown Vendor")


def resolve_hostname(ip: str) -> str:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except (socket.herror, socket.gaierror, OSError):
        return ""


def ping_host(ip: str, timeout: float = 1.0) -> Tuple[bool, Optional[int], Optional[float]]:
    is_win = platform.system().lower() == "windows"
    timeout_arg = str(max(1, int(timeout * 1000))) if is_win else str(max(1, int(round(timeout))))
    cmd = (
        ["ping", "-n", "1", "-w", timeout_arg, ip]
        if is_win
        else ["ping", "-c", "1", "-W", timeout_arg, ip]
    )

    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout + 1.5, check=False
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return False, None, None
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    if proc.returncode != 0:
        return False, None, None

    ttl_match = re.search(r"ttl[=:]\s*(\d+)", proc.stdout, re.IGNORECASE)
    ttl = int(ttl_match.group(1)) if ttl_match else None

    time_match = re.search(r"time[=<]\s*([\d.]+)\s*ms", proc.stdout, re.IGNORECASE)
    latency = float(time_match.group(1)) if time_match else elapsed_ms
    return True, ttl, round(latency, 2)


def tcp_probe_host(ip: str, probe_ports: Sequence[int], timeout: float) -> Tuple[bool, Optional[float]]:
    """Fallback host discovery via TCP connect on common ports when ICMP is filtered."""
    for port in probe_ports:
        t0 = time.perf_counter()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            try:
                res = sock.connect_ex((ip, port))
                # 0 = open; ECONNREFUSED (111 Linux / 61 macOS / 10061 Win) proves host is alive
                if res in (0, 111, 61, 10061):
                    return True, round((time.perf_counter() - t0) * 1000.0, 2)
            except OSError:
                continue
    return False, None


def discover_host(
    ip: str,
    timeout: float,
    skip_ping: bool,
    arp_hits: Dict[str, str],
) -> Optional[HostResult]:
    alive = False
    method = ""
    ttl: Optional[int] = None
    latency_ms: Optional[float] = None
    mac = arp_hits.get(ip, "")

    if mac:
        alive = True
        method = "arp-broadcast"
        # Optional quick ping to capture TTL/latency even when ARP already found it
        ok, ttl, latency_ms = ping_host(ip, timeout=min(timeout, 0.5))
        if ok:
            method = "arp+icmp"
    elif skip_ping:
        alive = True
        method = "assumed-up (-Pn)"
    else:
        alive, ttl, latency_ms = ping_host(ip, timeout=timeout)
        if alive:
            method = "icmp-ping"
        else:
            alive, latency_ms = tcp_probe_host(ip, (80, 443, 22, 445, 3389), timeout=timeout)
            if alive:
                method = "tcp-probe"

    if not alive:
        return None

    return HostResult(
        ip=ip,
        status="up",
        discovery_method=method,
        hostname=resolve_hostname(ip),
        mac_address=mac,
        vendor=lookup_vendor(mac) if mac else "",
        ttl=ttl,
        os_hint=infer_os_from_ttl(ttl),
        latency_ms=latency_ms,
    )


# ---------------------------------------------------------------------------
# TCP & UDP Port Scanning + Banner / TLS Grabbing
# ---------------------------------------------------------------------------

def sanitize_banner(raw: bytes, max_len: int = 120) -> str:
    text = raw.decode("utf-8", errors="replace")
    server_match = re.search(r"(?im)^server:\s*(.+)$", text)
    if server_match:
        return server_match.group(1).strip()[:max_len]
    first_line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    clean = re.sub(r"[\x00-\x1f\x7f]+", " ", first_line).strip()
    return clean[:max_len]


def grab_tls_subject(ip: str, port: int, timeout: float) -> str:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=ip) as tls_sock:
                proto = tls_sock.version() or "TLS"
                cipher = tls_sock.cipher()
                cipher_name = cipher[0] if cipher else ""
                cert = tls_sock.getpeercert(binary_form=False)
                if cert and "subject" in cert:
                    cn = next(
                        (v for rdn in cert["subject"] for k, v in rdn if k == "commonName"),
                        "",
                    )
                    return f"{proto} (CN={cn})" if cn else f"{proto} ({cipher_name})"
                return f"{proto} ({cipher_name})" if cipher_name else proto
    except OSError:
        return ""


def grab_banner(ip: str, port: int, timeout: float) -> Tuple[str, str]:
    tls_info = grab_tls_subject(ip, port, timeout) if port in TLS_PORTS else ""
    banner = ""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port in HTTP_PORTS:
                req = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: NetScanner/{VERSION}\r\n\r\n"
                sock.sendall(req.encode("ascii"))
                banner = sanitize_banner(sock.recv(1024))
            elif port == 6379:
                sock.sendall(b"PING\r\n")
                banner = sanitize_banner(sock.recv(256))
            else:
                try:
                    banner = sanitize_banner(sock.recv(1024))
                except socket.timeout:
                    sock.sendall(b"\r\n")
                    try:
                        banner = sanitize_banner(sock.recv(512))
                    except socket.timeout:
                        banner = ""
    except OSError:
        pass
    return banner, tls_info


def scan_tcp_port(ip: str, port: int, timeout: float, grab_banners: bool) -> Optional[PortFinding]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((ip, port)) != 0:
                return None
        except OSError:
            return None

    service = SERVICE_MAP.get(port, "")
    if not service:
        try:
            service = socket.getservbyport(port, "tcp")
        except OSError:
            service = "unknown"

    banner, tls_info = grab_banner(ip, port, timeout) if grab_banners else ("", "")
    risk_level, risk_note = RISK_PROFILES.get(port, ("INFO", ""))

    return PortFinding(
        port=port,
        protocol="tcp",
        state="open",
        service=service,
        banner=banner,
        tls_subject=tls_info,
        risk_level=risk_level,
        risk_note=risk_note,
    )


def _udp_probe_payload(port: int) -> bytes:
    """Return a protocol-valid UDP probe payload to elicit a real response."""
    if port == 53:
        # Minimal DNS standard query for version.bind / root NS
        return (
            b"\xaa\xaa\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x07version\x04bind\x00\x00\x10\x00\x03"
        )
    if port == 123:
        # NTP v3 client mode (LI=0, VN=3, Mode=3 -> 0x1b) + 47 zero bytes
        return b"\x1b" + b"\x00" * 47
    if port == 161:
        # SNMPv2c GetRequest for sysDescr.0 (community 'public')
        return (
            b"\x30\x29\x02\x01\x01\x04\x06public\xa0\x1c\x02\x04\x12\x34\x56\x78"
            b"\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x2b\x06\x01\x02"
            b"\x01\x01\x01\x00\x05\x00"
        )
    if port == 1900:
        return (
            b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
            b"MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
        )
    if port == 5353:
        return (
            b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01"
        )
    return b"\r\n"


def _parse_udp_reply(port: int, data: bytes) -> str:
    if port == 123 and len(data) >= 48:
        stratum = data[1]
        version = (data[0] >> 3) & 0x07
        return f"NTP v{version} (stratum={stratum})"
    if port == 53 and len(data) >= 12:
        txid, flags = struct.unpack("!HH", data[:4])
        rcode = flags & 0x0F
        return f"DNS response (txid=0x{txid:04x}, rcode={rcode})"
    if port == 161:
        return f"SNMP response ({len(data)} bytes — public community accepted)"
    return sanitize_banner(data)


def scan_udp_port(ip: str, port: int, timeout: float) -> Optional[PortFinding]:
    """Send a protocol-aware UDP probe and report the port open if a real reply arrives."""
    payload = _udp_probe_payload(port)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.sendto(payload, (ip, port))
            data, _ = sock.recvfrom(1024)
        except OSError:
            return None

    service = SERVICE_MAP.get(port, "unknown")
    banner = _parse_udp_reply(port, data)
    risk_level, risk_note = RISK_PROFILES.get(port, ("INFO", ""))

    return PortFinding(
        port=port,
        protocol="udp",
        state="open",
        service=service,
        banner=banner,
        tls_subject="",
        risk_level=risk_level,
        risk_note=risk_note,
    )


# ---------------------------------------------------------------------------
# Scan Orchestrator & Optional Simulation Mode
# ---------------------------------------------------------------------------

def run_live_scan(
    target_spec: str,
    tcp_ports: List[int],
    udp_ports: List[int],
    workers: int,
    timeout: float,
    skip_ping: bool,
    grab_banners: bool,
    use_arp: bool,
    quiet: bool,
) -> ScanReport:
    started = dt.datetime.now(dt.timezone.utc)
    t0 = time.perf_counter()

    target_ips = parse_targets(target_spec)

    if not quiet:
        print(f"[*] Target scope   : {target_spec} ({len(target_ips)} host(s))", file=sys.stderr)

    # Optional active Layer-2 ARP discovery
    arp_hits: Dict[str, str] = {}
    if use_arp:
        if not quiet:
            print("[*] Phase 0/2      : Running active L2 ARP broadcast discovery...", file=sys.stderr)
        arp_hits = arp_broadcast_discover(target_spec, timeout=max(1.0, timeout))

    # Phase 1: Concurrent host discovery
    if not quiet:
        print(f"[*] Phase 1/2      : Discovering active hosts (workers={workers})...", file=sys.stderr)

    active_hosts: List[HostResult] = []
    lock = threading.Lock()
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, max(1, len(target_ips)))) as pool:
        future_map = {
            pool.submit(discover_host, ip, timeout, skip_ping, arp_hits): ip
            for ip in target_ips
        }
        for fut in concurrent.futures.as_completed(future_map):
            res = fut.result()
            if res is not None:
                with lock:
                    active_hosts.append(res)
                    if not quiet:
                        lat = f", {res.latency_ms}ms" if res.latency_ms is not None else ""
                        print(f"    [+] Active host: {res.ip} ({res.discovery_method}{lat})", file=sys.stderr)

    active_hosts.sort(key=lambda h: ipaddress.ip_address(h.ip))

    # Refresh OS ARP cache AFTER live probes so newly contacted LAN devices get MAC + vendor
    post_arp = load_arp_table()
    for host in active_hosts:
        if not host.mac_address and host.ip in post_arp:
            host.mac_address = post_arp[host.ip]
            host.vendor = lookup_vendor(host.mac_address)

    # Phase 2: Concurrent TCP (+ optional UDP) port enumeration
    total_port_checks = len(tcp_ports) + len(udp_ports)
    if active_hosts and total_port_checks > 0:
        if not quiet:
            proto_note = f"{len(tcp_ports)} TCP" + (f" + {len(udp_ports)} UDP" if udp_ports else "")
            print(
                f"[*] Phase 2/2      : Scanning {proto_note} port(s) across {len(active_hosts)} active host(s)...",
                file=sys.stderr,
            )

        host_by_ip = {h.ip: h for h in active_hosts}
        tasks: List[Tuple[str, str, int]] = []
        for h in active_hosts:
            for p in tcp_ports:
                tasks.append(("tcp", h.ip, p))
            for p in udp_ports:
                tasks.append(("udp", h.ip, p))

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, max(1, len(tasks)))) as pool:
            fut_to_meta = {}
            for proto, ip, port in tasks:
                if proto == "tcp":
                    fut = pool.submit(scan_tcp_port, ip, port, timeout, grab_banners)
                else:
                    fut = pool.submit(scan_udp_port, ip, port, timeout)
                fut_to_meta[fut] = ip

            for fut in concurrent.futures.as_completed(fut_to_meta):
                ip = fut_to_meta[fut]
                finding = fut.result()
                if finding is not None:
                    host_by_ip[ip].open_ports.append(finding)

        for host in active_hosts:
            host.open_ports.sort(key=lambda f: (f.port, f.protocol))

    duration = round(time.perf_counter() - t0, 2)
    finished = dt.datetime.now(dt.timezone.utc)
    total_open = sum(len(h.open_ports) for h in active_hosts)

    return ScanReport(
        scanner_version=VERSION,
        mode="live",
        targets_input=target_spec,
        started_at=started.isoformat(),
        finished_at=finished.isoformat(),
        duration_seconds=duration,
        total_hosts_targeted=len(target_ips),
        active_hosts_count=len(active_hosts),
        total_open_ports=total_open,
        ports_scanned_count=total_port_checks,
        hosts=active_hosts,
    )


def run_simulated_scan() -> ScanReport:
    """Optional offline lab simulation of 192.168.50.0/24."""
    started = dt.datetime.now(dt.timezone.utc)
    sim_hosts = [
        HostResult(
            ip="192.168.50.1", status="up", discovery_method="icmp-ping",
            hostname="gw-core-01.corp.local", mac_address="00:1A:2B:44:91:01",
            vendor="Cisco / Ayecom", ttl=255, os_hint="Network Device (Cisco / BSD / Solaris)",
            latency_ms=1.12,
            open_ports=[
                PortFinding(22, "tcp", "open", "ssh", "SSH-2.0-Cisco-1.25", "", "INFO", ""),
                PortFinding(53, "udp", "open", "dns", "DNS response (txid=0xaaaa, rcode=0)", "", "INFO", ""),
                PortFinding(443, "tcp", "open", "https", "nginx/1.24.0", "TLSv1.3 (TLS_AES_256_GCM_SHA384)", "INFO", ""),
            ],
        ),
        HostResult(
            ip="192.168.50.10", status="up", discovery_method="icmp-ping",
            hostname="web-prod-01.corp.local", mac_address="00:50:56:8A:12:4C",
            vendor="VMware", ttl=64, os_hint="Linux / Unix / macOS", latency_ms=2.34,
            open_ports=[
                PortFinding(22, "tcp", "open", "ssh", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", "", "INFO", ""),
                PortFinding(80, "tcp", "open", "http", "nginx/1.24.0 (Ubuntu)", "", "LOW", RISK_PROFILES[80][1]),
                PortFinding(443, "tcp", "open", "https", "nginx/1.24.0 (Ubuntu)", "TLSv1.3 (TLS_AES_256_GCM_SHA384)", "INFO", ""),
            ],
        ),
        HostResult(
            ip="192.168.50.42", status="up", discovery_method="icmp-ping",
            hostname="db-staging-01.corp.local", mac_address="08:00:27:9E:5B:21",
            vendor="Oracle VirtualBox", ttl=64, os_hint="Linux / Unix / macOS", latency_ms=4.18,
            open_ports=[
                PortFinding(22, "tcp", "open", "ssh", "SSH-2.0-OpenSSH_8.9p1 Debian-3", "", "INFO", ""),
                PortFinding(3306, "tcp", "open", "mysql", "8.0.36-0ubuntu0.22.04.1", "", "HIGH", RISK_PROFILES[3306][1]),
                PortFinding(6379, "tcp", "open", "redis", "+PONG (unauthenticated)", "", "CRITICAL", RISK_PROFILES[6379][1]),
            ],
        ),
    ]
    finished = dt.datetime.now(dt.timezone.utc)
    return ScanReport(
        scanner_version=VERSION, mode="simulated", targets_input="192.168.50.0/24",
        started_at=started.isoformat(), finished_at=finished.isoformat(),
        duration_seconds=1.18, total_hosts_targeted=254, active_hosts_count=len(sim_hosts),
        total_open_ports=sum(len(h.open_ports) for h in sim_hosts),
        ports_scanned_count=len(TOP_PORTS) + len(DEFAULT_UDP_PORTS), hosts=sim_hosts,
    )


# ---------------------------------------------------------------------------
# Output Formatters (Terminal, JSON, CSV, Markdown)
# ---------------------------------------------------------------------------

def print_report(report: ScanReport, color: Colors) -> None:
    banner_line = "=" * 78
    print(color.cyan(banner_line))
    print(color.bold(f"  NETWORK SCANNER v{report.scanner_version}  |  Mode: {report.mode.upper()}"))
    print(color.cyan(banner_line))
    print(f"  Targets        : {report.targets_input} ({report.total_hosts_targeted} host(s))")
    print(f"  Ports Scanned  : {report.ports_scanned_count} port(s) per active host")
    print(f"  Active Hosts   : {color.green(str(report.active_hosts_count))} discovered")
    print(f"  Open Ports     : {color.yellow(str(report.total_open_ports))} total")
    print(f"  Duration       : {report.duration_seconds:.2f}s")
    print(color.cyan(banner_line))

    if not report.hosts:
        print("\n  No active hosts discovered.\n")
        return

    risk_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

    for host in report.hosts:
        host_header = f"\n[+] Host: {color.bold(host.ip)}"
        if host.hostname:
            host_header += f" ({host.hostname})"
        print(host_header)

        meta_parts = [f"Method: {host.discovery_method}"]
        if host.latency_ms is not None:
            meta_parts.append(f"Latency: {host.latency_ms} ms")
        if host.ttl is not None:
            meta_parts.append(f"TTL: {host.ttl} ({host.os_hint})")
        if host.mac_address:
            mac_str = f"MAC: {host.mac_address}"
            if host.vendor:
                mac_str += f" [{host.vendor}]"
            meta_parts.append(mac_str)
        print("    " + color.dim(" | ".join(meta_parts)))

        if not host.open_ports:
            print("    " + color.dim("No open ports found in scanned range."))
            continue

        print(f"    {'PORT':<10} {'STATE':<7} {'SERVICE':<16} {'RISK':<10} {'BANNER / DETAILS'}")
        print(f"    {'-'*9:<10} {'-'*6:<7} {'-'*15:<16} {'-'*9:<10} {'-'*32}")
        for f in host.open_ports:
            risk_counts[f.risk_level] = risk_counts.get(f.risk_level, 0) + 1
            detail = f.banner
            if f.tls_subject:
                detail = f"{detail} | {f.tls_subject}" if detail else f.tls_subject
            if not detail:
                detail = "-"
            port_col = f"{f.port}/{f.protocol}"
            print(
                f"    {port_col:<10} {color.green(f.state):<7} {f.service:<16} "
                f"{color.risk(f.risk_level):<10} {detail}"
            )
            if f.risk_note:
                print(f"               {color.dim('-> ' + f.risk_note)}")

    print("\n" + color.cyan(banner_line))
    print(
        f"  Risk Summary   : "
        f"{color.red('CRITICAL=' + str(risk_counts['CRITICAL']))}  "
        f"{color.red('HIGH=' + str(risk_counts['HIGH']))}  "
        f"{color.yellow('MEDIUM=' + str(risk_counts['MEDIUM']))}  "
        f"{color.cyan('LOW=' + str(risk_counts['LOW']))}  "
        f"{color.dim('INFO=' + str(risk_counts['INFO']))}"
    )
    print(color.cyan(banner_line) + "\n")


def export_json(report: ScanReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(asdict(report), fh, indent=2)


def export_csv(report: ScanReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "ip", "hostname", "status", "discovery_method", "latency_ms",
        "ttl", "os_hint", "mac_address", "vendor",
        "port", "protocol", "state", "service", "banner", "tls_subject",
        "risk_level", "risk_note",
    ]
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for host in report.hosts:
            if not host.open_ports:
                writer.writerow({
                    "ip": host.ip, "hostname": host.hostname, "status": host.status,
                    "discovery_method": host.discovery_method, "latency_ms": host.latency_ms,
                    "ttl": host.ttl, "os_hint": host.os_hint,
                    "mac_address": host.mac_address, "vendor": host.vendor,
                })
                continue
            for p in host.open_ports:
                writer.writerow({
                    "ip": host.ip, "hostname": host.hostname, "status": host.status,
                    "discovery_method": host.discovery_method, "latency_ms": host.latency_ms,
                    "ttl": host.ttl, "os_hint": host.os_hint,
                    "mac_address": host.mac_address, "vendor": host.vendor,
                    "port": p.port, "protocol": p.protocol, "state": p.state,
                    "service": p.service, "banner": p.banner, "tls_subject": p.tls_subject,
                    "risk_level": p.risk_level, "risk_note": p.risk_note,
                })


def export_markdown(report: ScanReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines: List[str] = [
        f"# Network Scan Report ({report.targets_input})",
        "",
        f"- **Scanner Version:** `{report.scanner_version}`",
        f"- **Mode:** `{report.mode}`",
        f"- **Started (UTC):** `{report.started_at}`",
        f"- **Duration:** `{report.duration_seconds:.2f}s`",
        f"- **Hosts Targeted / Active:** `{report.total_hosts_targeted}` / `{report.active_hosts_count}`",
        f"- **Ports Scanned per Host:** `{report.ports_scanned_count}`",
        f"- **Total Open Ports:** `{report.total_open_ports}`",
        "",
        "## Discovered Hosts & Services",
        "",
    ]

    if not report.hosts:
        lines.append("_No active hosts discovered._")
    else:
        for host in report.hosts:
            title = f"### {host.ip}" + (f" (`{host.hostname}`)" if host.hostname else "")
            lines.append(title)
            lines.append("")
            lines.append(
                f"- **Discovery:** {host.discovery_method} | "
                f"**Latency:** {host.latency_ms if host.latency_ms is not None else 'N/A'} ms | "
                f"**OS Hint:** {host.os_hint} (TTL={host.ttl if host.ttl is not None else 'N/A'})"
            )
            if host.mac_address:
                lines.append(f"- **MAC / Vendor:** `{host.mac_address}` ({host.vendor})")
            lines.append("")
            if not host.open_ports:
                lines.append("_No open ports detected in scanned range._")
                lines.append("")
                continue
            lines.append("| Port | Service | Risk | Banner / TLS Details | Recommendation |")
            lines.append("| :--- | :--- | :--- | :--- | :--- |")
            for f in host.open_ports:
                details = f.banner
                if f.tls_subject:
                    details = f"{details} / {f.tls_subject}" if details else f.tls_subject
                details = (details or "-").replace("|", "\\|")
                note = (f.risk_note or "-").replace("|", "\\|")
                lines.append(f"| `{f.port}/{f.protocol}` | {f.service} | **{f.risk_level}** | {details} | {note} |")
            lines.append("")

    path.write_text("\n".join(lines), encoding="utf-8")


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="network_scanner.py",
        description="Multi-threaded Python 3 live Network Scanner for host discovery, TCP/UDP port scanning, and service enumeration.",
    )
    parser.add_argument(
        "targets",
        nargs="?",
        help="Target IP, CIDR (192.168.1.0/24), range (192.168.1.1-50), hostname, or comma-separated list.",
    )
    parser.add_argument(
        "--auto",
        action="store_true",
        help="Auto-detect your active local network interface and scan its /24 LAN subnet.",
    )
    parser.add_argument(
        "-p", "--ports",
        default="top",
        help="TCP ports to scan: 'top' (34 ports), 'common' (74 ports), or custom list/ranges e.g. '22,80,8000-8080'. Default: top.",
    )
    parser.add_argument(
        "--udp",
        action="store_true",
        help="Also probe common UDP services (53/DNS, 123/NTP, 161/SNMP, 1900/SSDP, 5353/mDNS).",
    )
    parser.add_argument(
        "--udp-ports",
        default="",
        help="Custom UDP ports/ranges to probe (implies --udp), e.g. '53,123,161'.",
    )
    parser.add_argument(
        "--arp",
        action="store_true",
        help="Use active Layer-2 ARP broadcast discovery via Scapy (best for LAN; requires root/admin + scapy).",
    )
    parser.add_argument(
        "-w", "--workers",
        type=int,
        default=100,
        help="Maximum concurrent worker threads (default: 100).",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=1.0,
        help="Socket and ping timeout in seconds (default: 1.0).",
    )
    parser.add_argument(
        "-Pn", "--skip-ping",
        action="store_true",
        help="Skip host discovery and treat all target hosts as online.",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Disable active banner grabbing and TLS metadata checks.",
    )
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Suppress live phase/progress logs on stderr.",
    )
    parser.add_argument(
        "--simulate",
        action="store_true",
        help="Optional offline simulated scan (no network traffic).",
    )
    parser.add_argument(
        "--export-json",
        type=Path,
        help="Save scan results to a JSON file.",
    )
    parser.add_argument(
        "--export-csv",
        type=Path,
        help="Save scan results to a CSV file.",
    )
    parser.add_argument(
        "--export-md",
        type=Path,
        help="Save scan results to a Markdown report.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI terminal colors.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    target_spec = args.targets
    if args.auto and not target_spec:
        target_spec = detect_local_subnet()
        if not args.quiet:
            print(f"[*] Auto-detected local subnet: {target_spec}", file=sys.stderr)

    if not args.simulate and not target_spec:
        parser.error("Provide a target (e.g., 192.168.1.0/24 or 127.0.0.1) or pass --auto to scan your local subnet.")

    color = Colors(enabled=not args.no_color)

    try:
        if args.simulate:
            report = run_simulated_scan()
        else:
            tcp_ports = parse_ports(args.ports)
            if args.udp_ports:
                udp_ports = parse_ports(args.udp_ports)
            elif args.udp:
                udp_ports = list(DEFAULT_UDP_PORTS)
            else:
                udp_ports = []

            report = run_live_scan(
                target_spec=target_spec,
                tcp_ports=tcp_ports,
                udp_ports=udp_ports,
                workers=max(1, args.workers),
                timeout=max(0.1, args.timeout),
                skip_ping=args.skip_ping,
                grab_banners=not args.no_banner,
                use_arp=args.arp,
                quiet=args.quiet,
            )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nScan aborted by user.", file=sys.stderr)
        return 130

    print_report(report, color)

    if args.export_json:
        export_json(report, args.export_json)
        print(f"[+] JSON report saved to: {args.export_json}")
    if args.export_csv:
        export_csv(report, args.export_csv)
        print(f"[+] CSV report saved to: {args.export_csv}")
    if args.export_md:
        export_markdown(report, args.export_md)
        print(f"[+] Markdown report saved to: {args.export_md}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())