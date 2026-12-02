"""Local subnet host discovery using bounded concurrent TCP probes."""

import errno
import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional

from config import DISCOVERY_PROBE_PORTS
from scanner.validator import ValidationError

ALIVE_ERRNOS = {
    errno.ECONNREFUSED,
    10061,  # WSAECONNREFUSED — host is alive and actively sent TCP RST
    errno.ECONNRESET,
    10054,
}


def detect_local_subnet() -> str:
    """Detect the host's active LAN /24 IPv4 subnet."""
    local_ip = "127.0.0.1"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
    except OSError:
        pass
    net = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
    return str(net)


def _probe_host(ip_str: str, timeout: float) -> Optional[Dict[str, object]]:
    """Check if a host responds (TCP accept or RST) on common discovery ports."""
    started = time.perf_counter()
    open_ports: List[int] = []
    responded = False

    for port in DISCOVERY_PROBE_PORTS:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            rc = sock.connect_ex((ip_str, port))
            if rc == 0:
                responded = True
                open_ports.append(port)
            elif rc in ALIVE_ERRNOS:
                responded = True
        except OSError:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    if not responded:
        return None

    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    try:
        hostname = socket.gethostbyaddr(ip_str)[0]
    except OSError:
        hostname = ip_str

    return {
        "ip": ip_str,
        "hostname": hostname,
        "open_ports": open_ports,
        "response_ms": elapsed_ms,
        "status": "Online",
    }


def discover_subnet(
    subnet_cidr: Optional[str] = None,
    timeout: float = 0.25,
    max_workers: int = 64,
) -> Dict[str, object]:
    """Discover active IPv4 hosts in a private subnet (capped at /24 = 254 hosts)."""
    cidr = (subnet_cidr or "").strip() or detect_local_subnet()
    try:
        network = ipaddress.IPv4Network(cidr, strict=False)
    except (ValueError, ipaddress.AddressValueError) as exc:
        raise ValidationError(f"Invalid IPv4 subnet CIDR '{cidr}'. Example: 192.168.1.0/24") from exc

    if not (network.is_private or network.is_loopback or network.is_link_local):
        raise ValidationError("Subnet discovery is restricted to local and private IPv4 networks.")

    if network.num_addresses > 256:
        raise ValidationError("Subnet size is limited to /24 (max 256 addresses) for fast safe discovery.")

    hosts = [str(ip) for ip in network.hosts()] or [str(network.network_address)]
    started = time.perf_counter()
    discovered: List[Dict[str, object]] = []

    with ThreadPoolExecutor(max_workers=min(max_workers, len(hosts))) as executor:
        futures = {executor.submit(_probe_host, ip_str, timeout): ip_str for ip_str in hosts}
        for fut in as_completed(futures):
            res = fut.result()
            if res is not None:
                discovered.append(res)

    discovered.sort(key=lambda item: ipaddress.IPv4Address(str(item["ip"])))
    duration_sec = round(time.perf_counter() - started, 2)

    return {
        "subnet": str(network),
        "total_probed": len(hosts),
        "online_count": len(discovered),
        "duration_sec": duration_sec,
        "hosts": discovered,
    }
