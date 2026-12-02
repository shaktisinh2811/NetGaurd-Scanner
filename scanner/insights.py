"""Security observations, exposure hygiene score, and firewall remediation commands."""

from typing import Dict, List


def _fw_cmds(port: int, proto: str = "TCP") -> Dict[str, str]:
    """Generate Windows PowerShell and Linux UFW commands to block an exposed port."""
    return {
        "windows_cmd": f'New-NetFirewallRule -DisplayName "Block {proto} {port}" -Direction Inbound -Protocol {proto} -LocalPort {port} -Action Block',
        "linux_cmd": f"sudo ufw deny {port}/{proto.lower()}",
    }


PORT_OBSERVATIONS = {
    21: {
        "severity": "medium",
        "title": "FTP Service Detected (Port 21)",
        "observation": "Open FTP port detected. Standard FTP transmits credentials and files without encryption.",
        "recommendation": "Verify if file transfer is required; prefer SFTP (SSH) or FTPS where possible.",
        **_fw_cmds(21),
    },
    22: {
        "severity": "info",
        "title": "SSH Remote Access Detected (Port 22)",
        "observation": "Secure Shell (SSH) service is accessible on this host.",
        "recommendation": "Ensure key-based authentication is preferred, strong credentials are used, and access is restricted to trusted IPs.",
        "windows_cmd": 'New-NetFirewallRule -DisplayName "Restrict SSH 22" -Direction Inbound -Protocol TCP -LocalPort 22 -RemoteAddress LocalSubnet -Action Allow',
        "linux_cmd": "sudo ufw allow from 192.168.1.0/24 to any port 22 proto tcp",
    },
    23: {
        "severity": "high",
        "title": "Open Telnet Port Detected (Port 23)",
        "observation": "Telnet uses plaintext communication for authentication and terminal sessions.",
        "recommendation": "Review immediately and disable Telnet in favor of encrypted SSH if remote administration is required.",
        **_fw_cmds(23),
    },
    25: {
        "severity": "info",
        "title": "SMTP Mail Service Detected (Port 25)",
        "observation": "SMTP port is open for mail routing or relay.",
        "recommendation": "Verify relay restrictions and TLS configuration so the server cannot act as an open relay.",
        **_fw_cmds(25),
    },
    80: {
        "severity": "low",
        "title": "Unencrypted HTTP Port Detected (Port 80)",
        "observation": "HTTP service is listening without transport-layer encryption.",
        "recommendation": "Confirm whether traffic redirects to HTTPS (443) to protect data in transit.",
        **_fw_cmds(80),
    },
    110: {
        "severity": "medium",
        "title": "Unencrypted POP3 Port Detected (Port 110)",
        "observation": "Legacy POP3 mail retrieval port detected.",
        "recommendation": "Consider using encrypted POP3S (995) or modern authenticated mail protocols.",
        **_fw_cmds(110),
    },
    139: {
        "severity": "medium",
        "title": "NetBIOS Session Service Detected (Port 139)",
        "observation": "Legacy Windows file/printer sharing session port is open.",
        "recommendation": "Restrict NetBIOS exposure to trusted internal segments only.",
        **_fw_cmds(139),
    },
    143: {
        "severity": "medium",
        "title": "Unencrypted IMAP Port Detected (Port 143)",
        "observation": "Standard IMAP mail port detected.",
        "recommendation": "Prefer IMAPS (993) or enforce STARTTLS for encrypted mailbox access.",
        **_fw_cmds(143),
    },
    445: {
        "severity": "medium",
        "title": "SMB File Sharing Port Detected (Port 445)",
        "observation": "Server Message Block (SMB) port is open.",
        "recommendation": "Ensure SMB is only exposed on trusted internal networks and legacy SMBv1 is disabled.",
        **_fw_cmds(445),
    },
    1433: {
        "severity": "medium",
        "title": "MSSQL Database Port Detected (Port 1433)",
        "observation": "Microsoft SQL Server port is reachable on the network.",
        "recommendation": "Restrict database access via firewall rules to authorized application servers only.",
        **_fw_cmds(1433),
    },
    3306: {
        "severity": "medium",
        "title": "MySQL Database Port Detected (Port 3306)",
        "observation": "MySQL/MariaDB database service is listening externally or on the scanned interface.",
        "recommendation": "Bind the database to localhost if only local apps connect, or restrict access with firewall rules.",
        **_fw_cmds(3306),
    },
    3389: {
        "severity": "medium",
        "title": "Remote Desktop (RDP) Port Detected (Port 3389)",
        "observation": "Windows Remote Desktop service is open.",
        "recommendation": "Enable Network Level Authentication (NLA), strong passwords, and limit exposure behind VPN or trusted IPs.",
        **_fw_cmds(3389),
    },
    5432: {
        "severity": "medium",
        "title": "PostgreSQL Database Port Detected (Port 5432)",
        "observation": "PostgreSQL database service is reachable.",
        "recommendation": "Restrict client access via pg_hba.conf and firewall rules.",
        **_fw_cmds(5432),
    },
    5900: {
        "severity": "medium",
        "title": "VNC Remote Desktop Port Detected (Port 5900)",
        "observation": "VNC remote graphical access port is open.",
        "recommendation": "Tunnel VNC over SSH or VPN and verify strong authentication is enabled.",
        **_fw_cmds(5900),
    },
    6379: {
        "severity": "high",
        "title": "Redis Data Store Port Detected (Port 6379)",
        "observation": "Redis service port is open on the scanned address.",
        "recommendation": "Confirm Redis requires authentication (ACL/password) and is not unintentionally exposed.",
        **_fw_cmds(6379),
    },
    27017: {
        "severity": "medium",
        "title": "MongoDB Port Detected (Port 27017)",
        "observation": "MongoDB database port is reachable.",
        "recommendation": "Verify authentication is enforced and bind to internal/localhost interfaces when possible.",
        **_fw_cmds(27017),
    },
}

SEVERITY_PENALTY = {"high": 22, "medium": 12, "low": 5, "info": 2}


def calculate_exposure_score(port_results: List[Dict[str, object]]) -> Dict[str, object]:
    """Compute a 0-100 security hygiene score (100 = minimal exposure) from open ports."""
    open_ports = [p for p in port_results if p.get("status") == "Open"]
    penalty = 0
    for entry in open_ports:
        port = int(entry["port"])
        info_txt = str(entry.get("info", ""))
        if port in PORT_OBSERVATIONS:
            sev = PORT_OBSERVATIONS[port]["severity"]
            penalty += SEVERITY_PENALTY.get(sev, 4)
        else:
            penalty += 3
        if "EXPIRED" in info_txt:
            penalty += 18
        elif "Self-Signed / Unverified Cert" in info_txt:
            penalty += 6

    score = max(0, min(100, 100 - penalty))
    if score >= 90:
        grade, color = "Low Exposure", "green"
    elif score >= 70:
        grade, color = "Moderate Exposure", "cyan"
    elif score >= 45:
        grade, color = "Elevated Exposure", "amber"
    else:
        grade, color = "High Exposure", "red"

    return {
        "score": score,
        "grade": grade,
        "color": color,
        "open_count": len(open_ports),
    }


def generate_security_insights(port_results: List[Dict[str, object]]) -> List[Dict[str, str]]:
    """Generate non-alarmist security observations, hygiene score, and firewall commands."""
    open_ports = [p for p in port_results if p.get("status") == "Open"]
    filtered_ports = [p for p in port_results if p.get("status") == "Filtered"]
    insights: List[Dict[str, str]] = []

    for entry in open_ports:
        port = int(entry["port"])
        info_txt = str(entry.get("info", ""))

        if "EXPIRED" in info_txt:
            insights.append({
                "port": str(port),
                "severity": "high",
                "title": f"Expired SSL/TLS Certificate (Port {port})",
                "observation": f"TLS inspection reported an expired certificate ({info_txt}).",
                "recommendation": "Renew and deploy a valid TLS certificate immediately.",
                "windows_cmd": "",
                "linux_cmd": "sudo certbot renew",
            })
        elif "Self-Signed / Unverified Cert" in info_txt:
            insights.append({
                "port": str(port),
                "severity": "low",
                "title": f"Self-Signed / Untrusted TLS Certificate (Port {port})",
                "observation": "TLS certificate is self-signed or does not match the scanned hostname.",
                "recommendation": "Use a trusted CA certificate for production or public endpoints.",
                "windows_cmd": "",
                "linux_cmd": "",
            })

        if port in PORT_OBSERVATIONS:
            rule = PORT_OBSERVATIONS[port]
            insights.append({
                "port": str(port),
                "severity": rule["severity"],
                "title": rule["title"],
                "observation": rule["observation"],
                "recommendation": rule["recommendation"],
                "windows_cmd": rule.get("windows_cmd", ""),
                "linux_cmd": rule.get("linux_cmd", ""),
            })

    if len(open_ports) >= 10:
        insights.append({
            "port": "Multiple",
            "severity": "low",
            "title": f"Broad Attack Surface ({len(open_ports)} Open Ports)",
            "observation": f"{len(open_ports)} open ports were observed during this scan.",
            "recommendation": "Review all listening services and close or firewall any ports that are not actively needed.",
            "windows_cmd": "",
            "linux_cmd": "sudo ufw status numbered",
        })
    elif len(open_ports) > 0 and not insights:
        insights.append({
            "port": ", ".join(str(p["port"]) for p in open_ports[:5]),
            "severity": "info",
            "title": "Open Ports Observed",
            "observation": f"{len(open_ports)} open port(s) detected. No high-risk legacy ports (such as Telnet or FTP) were found.",
            "recommendation": "Periodically review open services to ensure only intended ports remain exposed.",
            "windows_cmd": "",
            "linux_cmd": "",
        })
    elif len(open_ports) == 0:
        insights.append({
            "port": "None",
            "severity": "info",
            "title": "No Open Ports Detected",
            "observation": "None of the scanned ports accepted connections.",
            "recommendation": (
                f"{len(filtered_ports)} port(s) timed out (Filtered), suggesting firewall filtering or an unreachable host."
                if filtered_ports
                else "All scanned ports responded as Closed or unreachable."
            ),
            "windows_cmd": "",
            "linux_cmd": "",
        })

    insights.append({
        "port": "Note",
        "severity": "info",
        "title": "Assessment Scope Notice",
        "observation": "These findings are informational port-state observations, not confirmed vulnerability assessments.",
        "recommendation": "Verify service configurations and authorization policies directly on the host.",
        "windows_cmd": "",
        "linux_cmd": "",
    })

    return insights
