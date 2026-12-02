"""Target validation, hostname resolution, port parsing, and safety checks."""

import ipaddress
import re
import socket
from typing import Dict, List, Tuple

HOSTNAME_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


class ValidationError(ValueError):
    """Raised when scan input fails syntax, range, or safety validation."""


def is_valid_ipv4(value: str) -> bool:
    """Return True if value is a valid IPv4 address string."""
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except (ipaddress.AddressValueError, AttributeError):
        return False


def is_valid_hostname(value: str) -> bool:
    """Return True if value is a syntactically valid hostname."""
    host = (value or "").strip().rstrip(".")
    if not host or len(host) > 253:
        return False
    labels = host.split(".")
    return all(HOSTNAME_LABEL_RE.match(label) for label in labels)


def is_private_or_local_ip(ip_str: str) -> bool:
    """Return True if IPv4 address is loopback, private (RFC1918), or link-local."""
    ip_obj = ipaddress.IPv4Address(ip_str)
    return (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
    )


def resolve_target(target: str, restrict_private_only: bool = True) -> Dict[str, object]:
    """Validate an IPv4 or hostname target, resolve it to IPv4, and enforce safety policy."""
    raw = (target or "").strip()
    if not raw:
        raise ValidationError("Target IP address or hostname is required.")

    if any(ch in raw for ch in ("/", " ", "\\", "@", ":")):
        raise ValidationError(
            "Enter a single IPv4 address or hostname without ports, paths, or CIDR notation."
        )

    # Check if user entered something that looks like a malformed IPv4 (all digits and dots)
    if all(ch.isdigit() or ch == "." for ch in raw):
        if not is_valid_ipv4(raw):
            raise ValidationError(f"Invalid IPv4 address: '{raw}'.")
        resolved_ip = str(ipaddress.IPv4Address(raw))
        try:
            hostname = socket.gethostbyaddr(resolved_ip)[0]
        except (socket.herror, socket.gaierror, OSError):
            hostname = resolved_ip
    else:
        if not is_valid_hostname(raw):
            raise ValidationError(f"Invalid IPv4 address or hostname: '{raw}'.")
        try:
            addr_info = socket.getaddrinfo(raw, None, socket.AF_INET, socket.SOCK_STREAM)
            if not addr_info:
                raise ValidationError(f"Could not resolve hostname '{raw}' to an IPv4 address.")
            resolved_ip = addr_info[0][4][0]
            hostname = raw
        except socket.gaierror as exc:
            raise ValidationError(f"DNS resolution failed for '{raw}': {exc}") from exc

    ip_obj = ipaddress.IPv4Address(resolved_ip)
    if ip_obj.is_multicast or ip_obj.is_unspecified or resolved_ip == "255.255.255.255":
        raise ValidationError(f"Target IP '{resolved_ip}' is not a valid unicast scan target.")

    is_local_or_private = is_private_or_local_ip(resolved_ip)
    if restrict_private_only and not is_local_or_private:
        raise ValidationError(
            f"Safety Policy: Target '{raw}' ({resolved_ip}) is an external/public IP. "
            "Scanning is restricted to localhost and private networks by default. "
            "Enable external authorized targets in Settings only for systems you own or have explicit permission to test."
        )

    return {
        "input_target": raw,
        "target_ip": resolved_ip,
        "hostname": hostname,
        "is_private_or_local": is_local_or_private,
    }


def parse_ports(port_spec: str) -> List[int]:
    """Parse single ports, comma-separated ports, and dash ranges (e.g., '22,80,100-200')."""
    spec = (port_spec or "").strip()
    if not spec:
        raise ValidationError("Port range is required (e.g., 80, 1-1000, or 22,80,443).")

    ports = set()
    tokens = [tok.strip() for tok in spec.split(",") if tok.strip()]
    if not tokens:
        raise ValidationError("No valid ports found in port specification.")

    for token in tokens:
        if "-" in token:
            parts = token.split("-")
            if len(parts) != 2 or not parts[0].strip().isdigit() or not parts[1].strip().isdigit():
                raise ValidationError(f"Invalid port range '{token}'. Use format start-end (e.g., 1-1000).")
            start = int(parts[0].strip())
            end = int(parts[1].strip())
            if start < 1 or end > 65535 or start > end:
                raise ValidationError(
                    f"Port range '{token}' is out of bounds. Valid TCP ports are 1–65535 with start <= end."
                )
            ports.update(range(start, end + 1))
        else:
            if not token.isdigit():
                raise ValidationError(f"Invalid port number '{token}'. Ports must be integers between 1 and 65535.")
            port = int(token)
            if port < 1 or port > 65535:
                raise ValidationError(f"Port {port} is out of range (must be 1–65535).")
            ports.add(port)

    return sorted(ports)


def validate_scan_parameters(
    speed: str,
    timeout: object,
    max_workers: object,
    speed_profiles: Dict[str, Dict[str, object]],
    min_timeout: float,
    max_timeout: float,
    max_workers_limit: int,
) -> Tuple[str, float, int]:
    """Validate and normalize scan speed, timeout, and concurrency limits."""
    speed_key = (speed or "normal").strip().lower()
    if speed_key not in speed_profiles:
        raise ValidationError(f"Invalid scan speed '{speed}'. Choose slow, normal, or fast.")

    profile = speed_profiles[speed_key]

    if timeout is None or timeout == "":
        resolved_timeout = float(profile["timeout"])
    else:
        try:
            resolved_timeout = float(timeout)
        except (TypeError, ValueError) as exc:
            raise ValidationError("Timeout must be a numeric value in seconds.") from exc
        if resolved_timeout < min_timeout or resolved_timeout > max_timeout:
            raise ValidationError(f"Timeout must be between {min_timeout}s and {max_timeout}s.")

    if max_workers is None or max_workers == "":
        resolved_workers = int(profile["workers"])
    else:
        try:
            resolved_workers = int(max_workers)
        except (TypeError, ValueError) as exc:
            raise ValidationError("Max concurrent connections must be an integer.") from exc
        if resolved_workers < 1 or resolved_workers > max_workers_limit:
            raise ValidationError(
                f"Concurrent connections must be between 1 and {max_workers_limit}."
            )

    return speed_key, round(resolved_timeout, 2), resolved_workers


def validate_protocol(protocol: object) -> str:
    """Validate and normalize scan protocol selection (TCP, UDP, or BOTH)."""
    proto = str(protocol or "TCP").strip().upper()
    if proto not in ("TCP", "UDP", "BOTH"):
        raise ValidationError(f"Invalid protocol '{protocol}'. Choose TCP, UDP, or BOTH.")
    return proto
