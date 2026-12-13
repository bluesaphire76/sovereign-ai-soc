"""Exposure report: Markdown, CSV and PDF exports of the current exposure."""

from __future__ import annotations

import csv
import io
from datetime import datetime
from html import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

CSV_FIELDS = (
    "risk_score", "risk_band", "cve_id", "kev", "kev_due_date", "epss_score", "cvss_score",
    "cvss_severity", "asset_name", "asset_ip", "source", "confidence", "package_name",
    "package_version", "status", "first_seen", "last_seen", "title",
)
BAND_COLOURS = {"CRITICAL": "#c8102e", "HIGH": "#ea580c", "MEDIUM": "#c28a00", "LOW": "#2563eb"}


def _fmt(value) -> str:
    if value is None or value == "":
        return "-"
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M UTC")
    if isinstance(value, float):
        return f"{value:.3f}".rstrip("0").rstrip(".")
    return str(value)


def _flat(finding: dict) -> dict:
    asset = finding.get("asset") or {}
    row = {key: finding.get(key) for key in CSV_FIELDS}
    row["asset_name"] = asset.get("name")
    row["asset_ip"] = asset.get("ip")
    return row


def build_csv(findings: list[dict]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS)
    writer.writeheader()
    for finding in findings:
        row = _flat(finding)
        # Spreadsheet formula injection: values never start with = + - @.
        writer.writerow({k: ("'" + str(v)) if isinstance(v, str) and v[:1] in "=+-@" else v for k, v in row.items()})
    return buffer.getvalue()


def build_markdown(summary: dict, findings: list[dict], assets: list[dict]) -> str:
    f = summary["findings"]
    a = summary["assets"]
    lines = [
        "# Exposure report",
        "",
        f"Generated: {_fmt(summary['generated_at'])}",
        "",
        f"Exposure score: **{summary['exposure_score']}** ({summary['exposure_band']})",
        "",
        "## Summary",
        "",
        "| Measure | Value |",
        "|---|---:|",
        f"| Assets | {a['total']} |",
        f"| New in the last 7 days | {a['new_last_7_days']} |",
        f"| Assets with open findings | {a['with_open_findings']} |",
        f"| Open findings | {f['open']} |",
        f"| Critical / High / Medium / Low | {f['by_band']['critical']} / {f['by_band']['high']} / {f['by_band']['medium']} / {f['by_band']['low']} |",
        f"| Known exploited (CISA KEV) | {f['kev']} |",
        f"| EPSS 10% or higher | {f['epss_high']} |",
        "",
        "## Assets by risk",
        "",
        "| Risk | Asset | Address | OS | Open | KEV |",
        "|---:|---|---|---|---:|---:|",
    ]
    for asset in assets:
        lines.append(
            f"| {asset['risk_score']} {asset['risk_band']} | {asset['name']} | {asset['ip']} | "
            f"{_fmt(asset.get('os_name'))} | {asset['open_findings']} | {asset['kev_findings']} |"
        )
    lines += [
        "",
        "## Open findings",
        "",
        "| Risk | CVE / check | KEV | EPSS | CVSS | Asset | Package / service | Source |",
        "|---:|---|---|---:|---:|---|---|---|",
    ]
    for finding in findings:
        asset = finding.get("asset") or {}
        package = " ".join(p for p in (finding.get("package_name"), finding.get("package_version")) if p)
        lines.append(
            f"| {finding['risk_score']} {finding['risk_band']} | {finding['cve_id']} | "
            f"{'yes' if finding['kev'] else '-'} | {_fmt(finding.get('epss_score'))} | "
            f"{_fmt(finding.get('cvss_score'))} | {asset.get('name', '-')} | {package or '-'} | "
            f"{finding['source']} ({finding['confidence']}) |"
        )
    lines += [
        "",
        "## Notes",
        "",
        "- Findings with source `scan` match the product version seen on the network against NVD "
        "ranges; distributions may have backported the fix. Confirm on the host.",
        "- Findings with source `wazuh` come from the Wazuh vulnerability detector on hosts with an agent.",
        "- Findings with source `check` are exposure or configuration checks seen on the network (CHK-... ids, "
        "or the CVE the check proves).",
        "- Risk: CISA KEV first, then EPSS, then CVSS, scaled by the asset criticality.",
        "",
    ]
    return "\n".join(lines)


def build_pdf(summary: dict, findings: list[dict], assets: list[dict]) -> bytes:
    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer, pagesize=landscape(A4), leftMargin=1.5 * cm, rightMargin=1.5 * cm,
        topMargin=1.5 * cm, bottomMargin=1.5 * cm, title="Exposure report",
    )
    styles = getSampleStyleSheet()
    small = styles["BodyText"].clone("small", fontSize=8, leading=10)
    story = [
        Paragraph("Exposure report", styles["Title"]),
        Paragraph(f"Generated {escape(_fmt(summary['generated_at']))}", styles["BodyText"]),
        Spacer(1, 0.3 * cm),
    ]
    f, a = summary["findings"], summary["assets"]
    kpis = [
        ["Exposure score", "Assets", "Open findings", "Critical", "High", "Known exploited (KEV)"],
        [f"{summary['exposure_score']} {summary['exposure_band']}", a["total"], f["open"],
         f["by_band"]["critical"], f["by_band"]["high"], f["kev"]],
    ]
    story.append(_table(kpis, header_colour="#1f2937"))
    story += [Spacer(1, 0.4 * cm), Paragraph("Assets by risk", styles["Heading2"])]
    rows = [["Risk", "Asset", "Address", "OS", "Open", "KEV"]]
    for asset in assets[:40]:
        rows.append([f"{asset['risk_score']} {asset['risk_band']}", Paragraph(escape(str(asset["name"])), small),
                     asset["ip"], Paragraph(escape(_fmt(asset.get("os_name"))), small),
                     asset["open_findings"], asset["kev_findings"]])
    story.append(_table(rows, bands=[asset["risk_band"] for asset in assets[:40]]))
    story += [Spacer(1, 0.4 * cm), Paragraph("Open findings (highest risk first)", styles["Heading2"])]
    rows = [["Risk", "CVE", "KEV", "EPSS", "CVSS", "Asset", "Package / service", "Source"]]
    for finding in findings[:150]:
        asset = finding.get("asset") or {}
        package = " ".join(p for p in (finding.get("package_name"), finding.get("package_version")) if p)
        rows.append([f"{finding['risk_score']} {finding['risk_band']}", finding["cve_id"],
                     "yes" if finding["kev"] else "-", _fmt(finding.get("epss_score")),
                     _fmt(finding.get("cvss_score")), Paragraph(escape(str(asset.get("name", "-"))), small),
                     Paragraph(escape(package or "-"), small), finding["source"]])
    story.append(_table(rows, bands=[finding["risk_band"] for finding in findings[:150]]))
    if len(findings) > 150:
        story.append(Paragraph(f"{len(findings) - 150} more findings in the CSV export.", small))
    document.build(story)
    return buffer.getvalue()


def _table(rows: list[list], header_colour: str = "#111827", bands: list[str] | None = None) -> Table:
    table = Table(rows, repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(header_colour)),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d1d5db")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]
    for index, band in enumerate(bands or [], start=1):
        colour = BAND_COLOURS.get(band)
        if colour:
            style.append(("TEXTCOLOR", (0, index), (0, index), colors.HexColor(colour)))
    table.setStyle(TableStyle(style))
    return table
