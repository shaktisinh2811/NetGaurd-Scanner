"""Configuration constants, scan speed profiles, service mappings, and defaults."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _load_dotenv(env_file: Path) -> None:
    """Load simple KEY=VALUE pairs from local .env without overriding existing env vars."""
    if not env_file.is_file():
        return
    try:
        for raw_line in env_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                val = val[1:-1]
            if key:
                os.environ.setdefault(key, val)
    except OSError:
        pass


_load_dotenv(BASE_DIR / ".env")

DATA_DIR = Path(os.environ.get("NETGUARD_DATA_DIR", str(BASE_DIR / "data")))
LOG_DIR = Path(os.environ.get("NETGUARD_LOG_DIR", str(BASE_DIR / "logs")))
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
DB_PATH = DATA_DIR / "port_scanner.db"
LOG_FILE = LOG_DIR / "scanner.log"

MAX_WORKERS_LIMIT = 300
MIN_TIMEOUT_SEC = 0.1
MAX_TIMEOUT_SEC = 10.0
MAX_SCAN_HISTORY_PORTS = 65535

SPEED_PROFILES = {
    "slow": {
        "label": "Slow Scan",
        "workers": 10,
        "timeout": 2.0,
        "description": "Low concurrency & higher timeout for noisy/firewalled networks",
    },
    "normal": {
        "label": "Normal Scan",
        "workers": 50,
        "timeout": 1.0,
        "description": "Balanced speed and accuracy for standard network checks",
    },
    "fast": {
        "label": "Fast Scan",
        "workers": 150,
        "timeout": 0.4,
        "description": "High concurrency & short timeout for local/fast networks",
    },
}

PORT_PRESETS = {
    "single_http": {
        "label": "Single Port (80)",
        "ports": "80",
    },
    "common": {
        "label": "Common Ports",
        "ports": "21,22,23,25,53,80,110,143,443,445,3306,3389,8080",
    },
    "top_1000": {
        "label": "Standard Range (1–1000)",
        "ports": "1-1000",
    },
    "full_tcp": {
        "label": "Full TCP Range (1–65535)",
        "ports": "1-65535",
    },
    "udp_common": {
        "label": "Common UDP Services",
        "ports": "53,67,68,69,123,137,161,500,514,1900,5353",
    },
}

HTTP_PROBE_PORTS = {80, 3000, 5000, 8000, 8008, 8080, 8888, 9090}
TLS_PROBE_PORTS = {443, 465, 636, 993, 995, 8443}
DISCOVERY_PROBE_PORTS = (80, 443, 22, 445, 135, 139, 3389, 8080)

DEFAULT_SETTINGS = {
    "default_timeout": 1.0,
    "max_workers": 100,
    "default_port_range": "21,22,23,25,53,80,110,143,443,445,3306,3389,8080",
    "default_export_format": "csv",
    "restrict_private_only": False,
    "auth_enabled": False,
    "auth_passcode_hash": "",
    "webhook_url": "",
    "sound_alerts": True,
    "require_admin_approval": False,
    "maintenance_mode": False,
    "maintenance_message": "NetGuard is currently under scheduled maintenance. Please check back shortly.",
}

COMMON_SERVICES = {
    20: ("FTP-Data", "File Transfer Protocol (Data Channel)"),
    21: ("FTP", "File Transfer Protocol (Control)"),
    22: ("SSH", "Secure Shell Remote Login"),
    23: ("Telnet", "Unencrypted Remote Terminal"),
    25: ("SMTP", "Simple Mail Transfer Protocol"),
    53: ("DNS", "Domain Name System"),
    67: ("DHCP-Server", "Dynamic Host Configuration Protocol"),
    68: ("DHCP-Client", "Dynamic Host Configuration Protocol"),
    69: ("TFTP", "Trivial File Transfer Protocol"),
    80: ("HTTP", "Hypertext Transfer Protocol"),
    110: ("POP3", "Post Office Protocol v3"),
    111: ("RPCBind", "Open Network Computing RPC"),
    123: ("NTP", "Network Time Protocol"),
    135: ("MSRPC", "Microsoft RPC Endpoint Mapper"),
    137: ("NetBIOS-NS", "NetBIOS Name Service"),
    138: ("NetBIOS-DGM", "NetBIOS Datagram Service"),
    139: ("NetBIOS-SSN", "NetBIOS Session Service"),
    143: ("IMAP", "Internet Message Access Protocol"),
    161: ("SNMP", "Simple Network Management Protocol"),
    389: ("LDAP", "Lightweight Directory Access Protocol"),
    443: ("HTTPS", "HTTP over TLS/SSL"),
    445: ("SMB", "Server Message Block / File Sharing"),
    465: ("SMTPS", "SMTP over TLS/SSL"),
    500: ("IKE", "Internet Key Exchange (VPN)"),
    514: ("Syslog", "System Logging Service"),
    587: ("SMTP-Submission", "Authenticated Mail Submission"),
    636: ("LDAPS", "LDAP over TLS/SSL"),
    993: ("IMAPS", "IMAP over TLS/SSL"),
    995: ("POP3S", "POP3 over TLS/SSL"),
    1433: ("MSSQL", "Microsoft SQL Server"),
    1521: ("Oracle-DB", "Oracle Database Listener"),
    1900: ("SSDP", "Simple Service Discovery Protocol (UPnP)"),
    2049: ("NFS", "Network File System"),
    3000: ("Dev-HTTP", "Web Development Server"),
    3306: ("MySQL", "MySQL / MariaDB Database"),
    3389: ("RDP", "Remote Desktop Protocol"),
    5000: ("HTTP-App", "Flask / Application Server / UPnP"),
    5353: ("mDNS", "Multicast DNS Service"),
    5432: ("PostgreSQL", "PostgreSQL Database Server"),
    5900: ("VNC", "Virtual Network Computing Remote Desktop"),
    6379: ("Redis", "Redis In-Memory Data Store"),
    8000: ("HTTP-Alt", "Alternate HTTP Web Service"),
    8080: ("HTTP Proxy", "Alternate HTTP / Proxy Service"),
    8443: ("HTTPS-Alt", "Alternate HTTPS Service"),
    8888: ("HTTP-Alt", "Alternate Web / Notebook Service"),
    9090: ("Web-Console", "Management / Prometheus Console"),
    27017: ("MongoDB", "MongoDB NoSQL Database"),
}
