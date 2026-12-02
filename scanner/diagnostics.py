"""Network diagnostics toolkit: Ping, DNS record lookup, and Public IP metadata."""

import platform
import re
import socket
import subprocess
import urllib.error
import urllib.request
import json
from typing import Dict, List

from scanner.validator import ValidationError, is_valid_hostname, is_valid_ipv4, resolve_target


def run_ping(target: str, count: int = 4, restrict_private_only: bool = False) -> Dict[str, object]:
    """Run an ICMP echo ping check against a validated IPv4 or hostname."""
    info = resolve_target(target, restrict_private_only=restrict_private_only)
    ip = str(info["target_ip"])
    count = max(1, min(6, int(count)))

    is_windows = platform.system().lower().startswith("win")
    cmd = (
        ["ping", "-n", str(count), "-w", "1500", ip]
        if is_windows
        else ["ping", "-c", str(count), "-W", "2", ip]
    )

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, shell=False)
        output = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    except (subprocess.SubprocessError, OSError) as exc:
        raise ValidationError(f"Ping command failed: {exc}") from exc

    loss_match = re.search(r"(\d+)%\s*(?:packet\s+)?loss", output, re.IGNORECASE)
    loss_pct = int(loss_match.group(1)) if loss_match else (0 if proc.returncode == 0 else 100)

    avg_ms = None
    if is_windows:
        m_avg = re.search(r"Average\s*=\s*(\d+)ms", output, re.IGNORECASE)
        if m_avg:
            avg_ms = float(m_avg.group(1))
    else:
        m_avg = re.search(r"=\s*[\d.]+/([\d.]+)/", output)
        if m_avg:
            avg_ms = round(float(m_avg.group(1)), 2)

    return {
        "target": info["input_target"],
        "target_ip": ip,
        "hostname": info["hostname"],
        "reachable": loss_pct < 100,
        "packet_loss_pct": loss_pct,
        "avg_rtt_ms": avg_ms,
        "raw_output": output.strip(),
    }


def _query_nslookup(host: str, rtype: str) -> List[str]:
    """Run nslookup safely for a single DNS record type and extract values."""
    try:
        proc = subprocess.run(
            ["nslookup", f"-type={rtype}", host],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False,
        )
        lines = []
        for raw in (proc.stdout or "").splitlines():
            line = raw.strip()
            if not line or line.startswith("Server:") or line.startswith("Address:"):
                continue
            if any(
                key in line.lower()
                for key in ("mail exchanger", "nameserver", "text =", "aaaa", "internet address")
            ):
                lines.append(line)
        return lines[:10]
    except (subprocess.SubprocessError, OSError):
        return []


def run_dns_lookup(target: str) -> Dict[str, object]:
    """Look up A, PTR, MX, NS, AAAA, and TXT DNS records for a hostname or IPv4."""
    raw = (target or "").strip()
    if not raw:
        raise ValidationError("Hostname or IPv4 address is required for DNS lookup.")

    a_records: List[str] = []
    ptr_records: List[str] = []
    extra_records: Dict[str, List[str]] = {"AAAA": [], "MX": [], "NS": [], "TXT": []}

    if is_valid_ipv4(raw):
        a_records.append(raw)
        try:
            host, aliases, _ = socket.gethostbyaddr(raw)
            ptr_records = [host] + list(aliases)
        except OSError:
            pass
    elif is_valid_hostname(raw):
        try:
            infos = socket.getaddrinfo(raw, None, socket.AF_INET, socket.SOCK_STREAM)
            a_records = sorted({item[4][0] for item in infos})
        except socket.gaierror as exc:
            raise ValidationError(f"DNS lookup failed for '{raw}': {exc}") from exc

        if a_records:
            try:
                ptr_records = [socket.gethostbyaddr(a_records[0])[0]]
            except OSError:
                pass
        for rtype in ("AAAA", "MX", "NS", "TXT"):
            extra_records[rtype] = _query_nslookup(raw, rtype)
    else:
        raise ValidationError(f"Invalid hostname or IPv4 address '{raw}'.")

    return {
        "query": raw,
        "A": a_records,
        "PTR": ptr_records,
        **extra_records,
    }


def lookup_ip_info(target: str, restrict_private_only: bool = False) -> Dict[str, object]:
    """Return network/ASN/ISP metadata for an authorized IPv4 or hostname."""
    info = resolve_target(target, restrict_private_only=restrict_private_only)
    ip = str(info["target_ip"])

    if info["is_private_or_local"]:
        return {
            **info,
            "scope": "Private / Local Network",
            "isp": "Local Area Network (RFC1918 / Loopback)",
            "asn": "Private",
            "location": "Local Host / LAN",
            "source": "local",
        }

    try:
        req = urllib.request.Request(
            f"https://ipwho.is/{ip}",
            headers={"User-Agent": "NetGuard-PortScanner/1.0"},
        )
        with urllib.request.urlopen(req, timeout=3.5) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        if payload.get("success", True):
            conn = payload.get("connection") or {}
            city = payload.get("city") or ""
            country = payload.get("country") or ""
            loc = ", ".join(part for part in (city, country) if part) or "Unknown"
            asn_val = conn.get("asn")
            return {
                **info,
                "scope": "Public / External IP",
                "isp": conn.get("isp") or conn.get("org") or "Unknown",
                "asn": f"AS{asn_val}" if asn_val else "Unknown",
                "location": loc,
                "source": "ipwho.is",
            }
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        pass

    return {
        **info,
        "scope": "Public / External IP",
        "isp": "Lookup unavailable (offline or rate-limited)",
        "asn": "Unknown",
        "location": "Unknown",
        "source": "fallback",
    }
