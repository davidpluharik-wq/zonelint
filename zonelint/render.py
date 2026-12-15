"""Text rendering for zonelint reports."""

from __future__ import annotations

from typing import List

from .model import Finding, ZoneResult

COLORS = {
    "error": "\x1b[31m",
    "warning": "\x1b[33m",
    "reset": "\x1b[0m",
    "bold": "\x1b[1m",
}


def _paint(text: str, color: str, enabled: bool) -> str:
    if not enabled:
        return text
    return "{}{}{}".format(COLORS.get(color, ""), text, COLORS["reset"])


def _finding_lines(findings: List[Finding], color: bool) -> List[str]:
    lines: List[str] = []
    for finding in findings:
        label = _paint(finding.severity.upper().ljust(7), finding.severity, color)
        lines.append(
            "  {} {}  {}  [{}]".format(
                label, finding.location().ljust(26), finding.message, finding.code
            )
        )
    return lines


def render_lint(result: ZoneResult, color: bool = False) -> str:
    lines = [
        "{}  {}".format(_paint("zone lint", "bold", color), result.file),
        "origin: {}  records: {}  score: {}/100".format(
            result.origin or "(none)", len(result.records), result.score()
        ),
    ]
    findings = result.sorted_findings()
    if not findings:
        lines.append("no findings")
    for severity in ("error", "warning"):
        group = [finding for finding in findings if finding.severity == severity]
        if not group:
            continue
        lines.append("")
        lines.append(
            "{} {}: {}".format(severity, "findings" if len(group) != 1 else "finding", len(group))
        )
        lines.extend(_finding_lines(group, color))
    lines.append("")
    lines.append(
        "{} errors, {} warnings; {} records".format(
            result.errors, result.warnings, len(result.records)
        )
    )
    return "\n".join(lines) + "\n"


def render_records(result: ZoneResult) -> str:
    rows = [("OWNER", "TTL", "CLASS", "TYPE", "RDATA", "SOURCE")]
    for record in result.records:
        rows.append(
            (
                record.owner,
                str(record.ttl),
                record.rrclass,
                record.rtype,
                record.rdata,
                "{}:{}".format(record.file, record.line) if record.line else record.file,
            )
        )
    widths = [max(len(row[index]) for row in rows) for index in range(5)]
    lines = ["{}  {}".format("records", result.file)]
    for row in rows:
        parts = [row[index].ljust(widths[index]) for index in range(5)]
        parts.append(row[5])
        lines.append("  ".join(parts).rstrip())
    return "\n".join(lines) + "\n"
