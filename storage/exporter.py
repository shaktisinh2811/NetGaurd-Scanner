"""Export scan results to CSV, TXT, JSON, and executive styled pure-Python PDF."""

import csv
import io
import json
from typing import Dict, List, Tuple


def export_csv(scan: Dict[str, object]) -> Tuple[bytes, str, str]:
    """Serialize scan port results to UTF-8 CSV bytes."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "# Target IP", scan["target_ip"],
        "Hostname", scan["hostname"],
        "Protocol", scan.get("protocol", "TCP"),
        "Note", scan.get("note", ""),
        "Created At", scan["created_at"],
    ])
    writer.writerow(["Port", "Protocol", "Status", "Service", "Response Time (ms)", "Additional Info"])
    for p in scan.get("ports", []):
        writer.writerow([
            p["port"],
            p["protocol"],
            p["status"],
            p["service"],
            p["response_time_ms"],
            p["info"],
        ])
    filename = f"scan_{scan['id']}_{scan['target_ip']}.csv"
    return buf.getvalue().encode("utf-8"), "text/csv; charset=utf-8", filename


def export_json(scan: Dict[str, object]) -> Tuple[bytes, str, str]:
    """Serialize complete scan record, insights, and ports to formatted JSON."""
    payload = json.dumps(scan, indent=2)
    filename = f"scan_{scan['id']}_{scan['target_ip']}.json"
    return payload.encode("utf-8"), "application/json; charset=utf-8", filename


def _build_report_lines(scan: Dict[str, object]) -> List[str]:
    """Build clean readable report lines for TXT export."""
    lines = [
        "NETGUARD NETWORK PORT SCANNER - SECURITY SCAN REPORT",
        "=" * 68,
        f"Scan ID         : #{scan['id']} ({scan['scan_uuid']})",
        f"Input Target    : {scan['input_target']}",
        f"Resolved IP     : {scan['target_ip']}",
        f"Hostname        : {scan['hostname']}",
        f"Protocol        : {scan.get('protocol', 'TCP')}",
        f"Port Range      : {scan['port_spec']}",
        f"Speed Profile   : {str(scan['speed']).title()} (timeout={scan['timeout']}s, workers={scan['max_workers']})",
        f"Status          : {str(scan['status']).upper()}",
        f"Duration        : {scan['duration_sec']}s",
        f"Timestamp (UTC) : {scan['created_at']}",
    ]
    if scan.get("note"):
        lines.append(f"Note / Label    : {scan['note']}")

    lines.extend([
        "",
        "SUMMARY COUNTS",
        "-" * 68,
        (
            f"Scanned: {scan['scanned_ports']}/{scan['total_ports']}  |  "
            f"Open: {scan['open_count']}  |  "
            f"Closed: {scan['closed_count']}  |  "
            f"Filtered: {scan['filtered_count']}  |  "
            f"Unknown: {scan['unknown_count']}"
        ),
        "",
        "SECURITY OBSERVATIONS & RECOMMENDATIONS",
        "-" * 68,
    ])
    for item in scan.get("insights", []):
        lines.append(f"[{str(item.get('severity', 'info')).upper()}] {item.get('title', '')}")
        lines.append(f"  Observation   : {item.get('observation', '')}")
        lines.append(f"  Recommendation: {item.get('recommendation', '')}")

    lines.extend([
        "",
        "PORT SCAN DETAILS",
        "-" * 68,
        f"{'PORT':<8} {'PROTO':<6} {'STATUS':<10} {'SERVICE':<16} {'RTT(ms)':<10} INFO",
    ])

    ports = scan.get("ports", [])
    display_ports = ports
    if len(ports) > 500:
        priority = [p for p in ports if p["status"] in ("Open", "Filtered", "Unknown")]
        closed_sample = [p for p in ports if p["status"] == "Closed"][:100]
        display_ports = sorted(priority + closed_sample, key=lambda x: int(x["port"]))
        lines.append(f"(Showing {len(display_ports)} prioritized ports out of {len(ports)} total scanned)")

    for p in display_ports:
        info_txt = str(p["info"])[:48]
        lines.append(
            f"{str(p['port']):<8} {str(p['protocol']):<6} {str(p['status']):<10} "
            f"{str(p['service'])[:15]:<16} {str(p['response_time_ms']):<10} {info_txt}"
        )

    return lines


def export_txt(scan: Dict[str, object]) -> Tuple[bytes, str, str]:
    """Serialize scan report to plain text."""
    content = "\n".join(_build_report_lines(scan)) + "\n"
    filename = f"scan_{scan['id']}_{scan['target_ip']}.txt"
    return content.encode("utf-8"), "text/plain; charset=utf-8", filename


def _pdf_escape(text: str) -> str:
    """Escape PDF string literals and keep Latin-1 safe characters."""
    ascii_text = str(text).encode("latin-1", errors="replace").decode("latin-1")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _pdf_text(x: float, y: float, text: str, font: str = "F1", size: int = 9, rgb=(0.12, 0.16, 0.24)) -> str:
    r, g, b = rgb
    return f"BT /{font} {size} Tf {r:.3f} {g:.3f} {b:.3f} rg 1 0 0 1 {x:.1f} {y:.1f} Tm ({_pdf_escape(text)}) Tj ET"


def _pdf_rect(x: float, y: float, w: float, h: float, fill_rgb=None, stroke_rgb=None) -> str:
    cmds = []
    if fill_rgb is not None:
        cmds.append(f"{fill_rgb[0]:.3f} {fill_rgb[1]:.3f} {fill_rgb[2]:.3f} rg")
    if stroke_rgb is not None:
        cmds.append(f"{stroke_rgb[0]:.3f} {stroke_rgb[1]:.3f} {stroke_rgb[2]:.3f} RG 0.6 w")
    op = "B" if (fill_rgb and stroke_rgb) else ("f" if fill_rgb else "S")
    cmds.append(f"{x:.1f} {y:.1f} {w:.1f} {h:.1f} re {op}")
    return "\n".join(cmds)


def _wrap_text(text: str, width: int) -> List[str]:
    words = str(text or "").split()
    if not words:
        return [""]
    lines: List[str] = []
    cur = words[0]
    for w in words[1:]:
        if len(cur) + 1 + len(w) <= width:
            cur += " " + w
        else:
            lines.append(cur)
            cur = w
    lines.append(cur)
    return lines


def export_pdf(scan: Dict[str, object]) -> Tuple[bytes, str, str]:
    """Generate a styled multi-page executive PDF report in pure Python."""
    pages_cmds: List[List[str]] = []

    def new_page(title_bar: bool = False) -> Tuple[List[str], float]:
        cmds: List[str] = []
        if title_bar:
            cmds.append(_pdf_rect(0, 712, 612, 80, fill_rgb=(0.06, 0.09, 0.17)))
            cmds.append(_pdf_rect(0, 708, 612, 4, fill_rgb=(0.13, 0.83, 0.93)))
            cmds.append(_pdf_text(36, 756, "NETGUARD SECURITY SCAN REPORT", font="F2", size=16, rgb=(1, 1, 1)))
            cmds.append(_pdf_text(
                36, 734,
                f"Target: {scan['target_ip']} ({scan['hostname']})  |  Scan #{scan['id']}  |  {scan.get('protocol', 'TCP')}",
                font="F1", size=9.5, rgb=(0.75, 0.86, 0.96),
            ))
            return cmds, 686.0
        cmds.append(_pdf_rect(0, 754, 612, 38, fill_rgb=(0.06, 0.09, 0.17)))
        cmds.append(_pdf_text(36, 768, f"NETGUARD SCAN REPORT — {scan['target_ip']} (Scan #{scan['id']})", font="F2", size=10, rgb=(1, 1, 1)))
        return cmds, 732.0

    cmds, y = new_page(title_bar=True)

    kpis = [
        ("SCANNED", f"{scan['scanned_ports']}/{scan['total_ports']}", (0.15, 0.39, 0.92)),
        ("OPEN PORTS", str(scan["open_count"]), (0.06, 0.65, 0.45)),
        ("CLOSED", str(scan["closed_count"]), (0.88, 0.19, 0.35)),
        ("FILTERED", str(scan["filtered_count"]), (0.85, 0.52, 0.04)),
    ]
    box_w = 128
    gap = 10
    start_x = 36
    for idx, (lbl, val, accent) in enumerate(kpis):
        bx = start_x + idx * (box_w + gap)
        cmds.append(_pdf_rect(bx, y - 48, box_w, 48, fill_rgb=(0.96, 0.97, 0.99), stroke_rgb=(0.84, 0.88, 0.94)))
        cmds.append(_pdf_rect(bx, y - 3, box_w, 3, fill_rgb=accent))
        cmds.append(_pdf_text(bx + 10, y - 18, lbl, font="F2", size=7.5, rgb=(0.40, 0.47, 0.58)))
        cmds.append(_pdf_text(bx + 10, y - 38, val, font="F2", size=14, rgb=accent))
    y -= 66

    meta_lines = [
        f"Input Target: {scan['input_target']}   |   Resolved IP: {scan['target_ip']}   |   Status: {str(scan['status']).upper()}",
        f"Port Range: {str(scan['port_spec'])[:48]}   |   Speed: {str(scan['speed']).title()} (timeout={scan['timeout']}s, threads={scan['max_workers']})",
        f"Duration: {scan['duration_sec']}s   |   Timestamp (UTC): {scan['created_at']}",
    ]
    if scan.get("note"):
        meta_lines.append(f"Note / Tag: {str(scan['note'])[:80]}")

    meta_h = 16 + len(meta_lines) * 14
    cmds.append(_pdf_rect(36, y - meta_h, 540, meta_h, fill_rgb=(0.98, 0.98, 0.99), stroke_rgb=(0.86, 0.89, 0.94)))
    my = y - 16
    for ml in meta_lines:
        cmds.append(_pdf_text(46, my, ml[:95], font="F1", size=8.5, rgb=(0.20, 0.25, 0.33)))
        my -= 14
    y -= (meta_h + 18)

    cmds.append(_pdf_text(36, y, "SECURITY OBSERVATIONS & RECOMMENDATIONS", font="F2", size=10.5, rgb=(0.06, 0.09, 0.17)))
    y -= 14
    sev_colors = {
        "high": (0.82, 0.12, 0.28),
        "medium": (0.80, 0.45, 0.02),
        "low": (0.02, 0.52, 0.68),
        "info": (0.23, 0.42, 0.78),
    }
    for ins in scan.get("insights", [])[:8]:
        sev = str(ins.get("severity", "info")).lower()
        scol = sev_colors.get(sev, (0.23, 0.42, 0.78))
        obs_lines = _wrap_text(f"{ins.get('observation', '')} Rec: {ins.get('recommendation', '')}", 88)[:2]
        block_h = 18 + len(obs_lines) * 11
        if y - block_h < 56:
            pages_cmds.append(cmds)
            cmds, y = new_page(title_bar=False)
        cmds.append(_pdf_rect(36, y - block_h, 540, block_h, fill_rgb=(0.97, 0.98, 1.0), stroke_rgb=(0.88, 0.91, 0.95)))
        cmds.append(_pdf_rect(36, y - block_h, 4, block_h, fill_rgb=scol))
        cmds.append(_pdf_text(46, y - 12, f"[{sev.upper()}] {str(ins.get('title', ''))[:78]}", font="F2", size=8.5, rgb=scol))
        oy = y - 24
        for ol in obs_lines:
            cmds.append(_pdf_text(46, oy, ol, font="F1", size=8, rgb=(0.25, 0.31, 0.40)))
            oy -= 11
        y -= (block_h + 6)

    y -= 10
    if y < 110:
        pages_cmds.append(cmds)
        cmds, y = new_page(title_bar=False)

    def draw_table_header(cur_cmds: List[str], cur_y: float) -> float:
        cur_cmds.append(_pdf_text(36, cur_y, "PORT SCAN DETAILS", font="F2", size=10.5, rgb=(0.06, 0.09, 0.17)))
        cur_y -= 16
        cur_cmds.append(_pdf_rect(36, cur_y - 18, 540, 18, fill_rgb=(0.09, 0.14, 0.25)))
        cur_cmds.append(_pdf_text(42, cur_y - 13, "PORT", font="F2", size=8, rgb=(1, 1, 1)))
        cur_cmds.append(_pdf_text(88, cur_y - 13, "PROTO", font="F2", size=8, rgb=(1, 1, 1)))
        cur_cmds.append(_pdf_text(132, cur_y - 13, "STATUS", font="F2", size=8, rgb=(1, 1, 1)))
        cur_cmds.append(_pdf_text(196, cur_y - 13, "SERVICE", font="F2", size=8, rgb=(1, 1, 1)))
        cur_cmds.append(_pdf_text(286, cur_y - 13, "RTT (ms)", font="F2", size=8, rgb=(1, 1, 1)))
        cur_cmds.append(_pdf_text(344, cur_y - 13, "DETAILS / BANNER", font="F2", size=8, rgb=(1, 1, 1)))
        return cur_y - 18

    y = draw_table_header(cmds, y)

    ports = scan.get("ports", [])
    display_ports = ports
    if len(ports) > 400:
        priority = [p for p in ports if p["status"] in ("Open", "Filtered", "Unknown")]
        closed_sample = [p for p in ports if p["status"] == "Closed"][:80]
        display_ports = sorted(priority + closed_sample, key=lambda x: (int(x["port"]), str(x["protocol"])))

    status_rgb = {
        "Open": (0.04, 0.58, 0.38),
        "Closed": (0.80, 0.16, 0.30),
        "Filtered": (0.78, 0.45, 0.02),
        "Unknown": (0.40, 0.45, 0.55),
    }

    for idx, p in enumerate(display_ports):
        if y - 16 < 44:
            pages_cmds.append(cmds)
            cmds, y = new_page(title_bar=False)
            y = draw_table_header(cmds, y)

        bg = (0.97, 0.98, 0.99) if idx % 2 == 1 else (1.0, 1.0, 1.0)
        cmds.append(_pdf_rect(36, y - 16, 540, 16, fill_rgb=bg, stroke_rgb=(0.90, 0.92, 0.95)))
        st = str(p["status"])
        cmds.append(_pdf_text(42, y - 11, str(p["port"]), font="F3", size=8, rgb=(0.1, 0.14, 0.22)))
        cmds.append(_pdf_text(88, y - 11, str(p["protocol"]), font="F1", size=8, rgb=(0.25, 0.30, 0.40)))
        cmds.append(_pdf_text(132, y - 11, st, font="F2", size=8, rgb=status_rgb.get(st, (0.2, 0.2, 0.2))))
        cmds.append(_pdf_text(196, y - 11, str(p["service"])[:15], font="F1", size=8, rgb=(0.15, 0.20, 0.28)))
        cmds.append(_pdf_text(286, y - 11, str(p["response_time_ms"]), font="F3", size=8, rgb=(0.25, 0.30, 0.40)))
        cmds.append(_pdf_text(344, y - 11, str(p["info"])[:42], font="F1", size=7.5, rgb=(0.35, 0.40, 0.50)))
        y -= 16

    pages_cmds.append(cmds)
    filename = f"scan_{scan['id']}_{scan['target_ip']}.pdf"
    return _compile_pdf_pages(pages_cmds, "Generated by NetGuard Network Port Scanner"), "application/pdf", filename


def _compile_pdf_pages(pages_cmds: List[List[str]], footer_prefix: str) -> bytes:
    """Assemble command lists into a valid multi-page PDF byte stream."""
    total_pages = len(pages_cmds)
    objects: List[bytes] = []

    def add_obj(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    catalog_id = add_obj(b"")
    pages_id = add_obj(b"")
    f1_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    f2_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
    f3_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

    page_ids: List[int] = []
    for page_num, p_cmds in enumerate(pages_cmds, start=1):
        p_cmds.append(_pdf_text(
            36, 22,
            f"{footer_prefix}   |   Page {page_num} of {total_pages}",
            font="F1", size=7.5, rgb=(0.50, 0.55, 0.65),
        ))
        stream_bytes = "\n".join(p_cmds).encode("latin-1", errors="replace")
        content_id = add_obj(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream"
        )
        page_id = add_obj(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {f1_id} 0 R /F2 {f2_id} 0 R /F3 {f3_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>".encode("ascii")
        )
        page_ids.append(page_id)

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[catalog_id - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii")
    objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")

    pdf_buf = io.BytesIO()
    pdf_buf.write(b"%PDF-1.4\n")
    offsets = [0]
    for idx, obj_bytes in enumerate(objects, start=1):
        offsets.append(pdf_buf.tell())
        pdf_buf.write(f"{idx} 0 obj\n".encode("ascii"))
        pdf_buf.write(obj_bytes)
        pdf_buf.write(b"\nendobj\n")

    xref_pos = pdf_buf.tell()
    pdf_buf.write(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    pdf_buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        pdf_buf.write(f"{off:010d} 00000 n \n".encode("ascii"))

    pdf_buf.write(
        f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return pdf_buf.getvalue()


def export_admin_audit_csv(overview: Dict[str, object]) -> Tuple[bytes, str, str]:
    """Export Super Admin users, visitor logs, and user scans as UTF-8 CSV."""
    buf = io.StringIO()
    w = csv.writer(buf)
    summary = overview.get("summary", {})
    w.writerow(["SECTION", "REGISTERED USERS", "UNIQUE VISITORS", "TOTAL VISITS", "USER LOGINS", "TOTAL SCANS"])
    w.writerow([
        "SUMMARY",
        summary.get("total_users", 0),
        summary.get("unique_visitors", 0),
        summary.get("total_visits", 0),
        summary.get("total_logins", 0),
        summary.get("total_scans", 0),
    ])
    w.writerow([])
    w.writerow(["USERS", "ID", "Name", "Email", "Mobile No", "Login IPv4", "Approved", "Blocked", "2FA", "Scans", "Last Target", "Logins", "Last Seen"])
    for u in overview.get("users", []):
        w.writerow([
            "USER",
            u.get("id"),
            f"{u.get('first_name', '')} {u.get('last_name', '')}".strip(),
            u.get("email", ""),
            u.get("mobile_no") or "",
            u.get("last_ip") or "",
            u.get("is_approved", True),
            u.get("is_blocked", False),
            u.get("totp_enabled", False),
            u.get("scan_count", 0),
            u.get("last_scan_target") or "",
            u.get("login_count", 0),
            u.get("last_seen_at") or "",
        ])
    w.writerow([])
    w.writerow(["USER_SCANS", "Time", "User Email", "Target IP", "Hostname", "Ports", "Protocol", "Open", "Status"])
    for sc in overview.get("user_scans", []):
        w.writerow([
            "SCAN",
            sc.get("created_at", ""),
            sc.get("user_email", ""),
            sc.get("target_ip", ""),
            sc.get("hostname", ""),
            sc.get("port_spec", ""),
            sc.get("protocol", ""),
            sc.get("open_count", 0),
            sc.get("status", ""),
        ])
    w.writerow([])
    w.writerow(["VISITS", "Time", "Event", "Visitor IP", "User / Email", "Details", "User-Agent"])
    for v in overview.get("visits", []):
        w.writerow([
            "VISIT",
            v.get("created_at", ""),
            v.get("event", ""),
            v.get("visitor_ip", ""),
            v.get("user_email", "") or "Guest",
            v.get("details", ""),
            v.get("user_agent", ""),
        ])
    return buf.getvalue().encode("utf-8"), "text/csv; charset=utf-8", "netguard_admin_audit.csv"


def export_admin_audit_json(overview: Dict[str, object]) -> Tuple[bytes, str, str]:
    """Export Super Admin overview as formatted JSON."""
    return json.dumps(overview, indent=2).encode("utf-8"), "application/json; charset=utf-8", "netguard_admin_audit.json"


def export_admin_audit_pdf(overview: Dict[str, object]) -> Tuple[bytes, str, str]:
    """Generate a styled PDF Super Admin audit report."""
    pages_cmds: List[List[str]] = []

    def new_page(title_bar: bool = False) -> Tuple[List[str], float]:
        cmds: List[str] = []
        if title_bar:
            cmds.append(_pdf_rect(0, 712, 612, 80, fill_rgb=(0.06, 0.09, 0.17)))
            cmds.append(_pdf_rect(0, 708, 612, 4, fill_rgb=(0.96, 0.62, 0.04)))
            cmds.append(_pdf_text(36, 756, "NETGUARD SUPER ADMIN AUDIT REPORT", font="F2", size=16, rgb=(1, 1, 1)))
            cmds.append(_pdf_text(36, 736, "Users, Visitors, Security Events & Scan Activity", font="F1", size=9.5, rgb=(0.82, 0.88, 0.96)))
            return cmds, 686.0
        return cmds, 748.0

    cmds, y = new_page(title_bar=True)
    summary = overview.get("summary", {})
    cmds.append(_pdf_text(
        36, y,
        (
            f"Users: {summary.get('total_users', 0)}  |  Online: {summary.get('online_users', 0)}  |  "
            f"Unique Visitors: {summary.get('unique_visitors', 0)}  |  Visits: {summary.get('total_visits', 0)}  |  "
            f"Scans: {summary.get('total_scans', 0)}"
        ),
        font="F2", size=9.5, rgb=(0.1, 0.14, 0.22),
    ))
    y -= 24

    def write_section(title: str, rows: List[str]) -> None:
        nonlocal cmds, y
        if y < 90:
            pages_cmds.append(cmds)
            cmds, y = new_page()
        cmds.append(_pdf_text(36, y, title, font="F2", size=11, rgb=(0.06, 0.25, 0.45)))
        y -= 16
        for row_txt in rows:
            if y < 48:
                pages_cmds.append(cmds)
                cmds, y = new_page()
            cmds.append(_pdf_text(36, y, row_txt[:105], font="F3", size=8, rgb=(0.16, 0.20, 0.28)))
            y -= 13
        y -= 10

    user_lines = [
        f"#{u.get('id')} {u.get('first_name')} {u.get('last_name')} <{u.get('email')}> "
        f"Mob={u.get('mobile_no') or '-'} IP={u.get('last_ip') or '-'} | "
        f"Approved={bool(u.get('is_approved', True))} Blocked={bool(u.get('is_blocked', False))} "
        f"Scans={u.get('scan_count', 0)} Logins={u.get('login_count', 0)}"
        for u in overview.get("users", [])
    ] or ["No registered users."]
    write_section("REGISTERED USERS", user_lines)

    scan_lines = [
        f"{str(sc.get('created_at', ''))[:19]} | {sc.get('user_email')} -> {sc.get('target_ip')} "
        f"({sc.get('port_spec')} {sc.get('protocol')}) Open={sc.get('open_count')} [{sc.get('status')}]"
        for sc in overview.get("user_scans", [])[:60]
    ] or ["No scans recorded."]
    write_section("USER SCAN ACTIVITY", scan_lines)

    visit_lines = [
        f"{str(v.get('created_at', ''))[:19]} | {v.get('event')} | {v.get('visitor_ip')} | "
        f"{v.get('user_email') or 'Guest'} | {v.get('details', '')}"
        for v in overview.get("visits", [])[:80]
    ] or ["No visitor logs."]
    write_section("VISITOR & ACCESS LOGS", visit_lines)

    pages_cmds.append(cmds)
    return _compile_pdf_pages(pages_cmds, "NetGuard Super Admin Audit"), "application/pdf", "netguard_admin_audit.pdf"


EXPORTERS = {
    "csv": export_csv,
    "json": export_json,
    "txt": export_txt,
    "pdf": export_pdf,
}

ADMIN_EXPORTERS = {
    "csv": export_admin_audit_csv,
    "json": export_admin_audit_json,
    "pdf": export_admin_audit_pdf,
}
