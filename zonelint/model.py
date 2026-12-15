"""Shared data structures for zonelint."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


class ZonelintError(Exception):
    """Raised for an unreadable input file or a usage-level failure."""


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str  # "error" or "warning"
    message: str
    file: str = ""
    line: int = 0
    owner: str = ""

    def location(self) -> str:
        if self.file and self.line:
            return "{}:{}".format(self.file, self.line)
        if self.file:
            return self.file
        return "-"

    def sort_key(self):
        return (
            self.severity != "error",
            self.file,
            self.line,
            self.code,
            self.owner,
            self.message,
        )

    def as_dict(self) -> dict:
        payload = {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
        }
        if self.file:
            payload["file"] = self.file
        if self.line:
            payload["line"] = self.line
        if self.owner:
            payload["owner"] = self.owner
        return payload


@dataclass
class Record:
    owner: str
    ttl: int
    rrclass: str
    rtype: str
    rdata: str
    data: Dict[str, Any]
    file: str
    line: int

    def as_dict(self) -> dict:
        return {
            "owner": self.owner,
            "ttl": self.ttl,
            "class": self.rrclass,
            "type": self.rtype,
            "rdata": self.rdata,
            "file": self.file,
            "line": self.line,
        }


@dataclass
class ZoneResult:
    file: str
    origin: Optional[str] = None
    records: List[Record] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    @property
    def errors(self) -> int:
        return sum(1 for finding in self.findings if finding.severity == "error")

    @property
    def warnings(self) -> int:
        return sum(1 for finding in self.findings if finding.severity == "warning")

    def sorted_findings(self) -> List[Finding]:
        return sorted(self.findings, key=lambda finding: finding.sort_key())

    def score(self) -> int:
        return max(0, 100 - 12 * self.errors - 3 * self.warnings)

    def summary(self) -> dict:
        return {
            "errors": self.errors,
            "warnings": self.warnings,
            "findings": len(self.findings),
            "records": len(self.records),
        }

    def as_dict(self, command: str, version: str, include_records: bool = True) -> dict:
        payload: Dict[str, Any] = {
            "command": command,
            "version": version,
            "file": self.file,
            "origin": self.origin,
            "score": self.score(),
            "summary": self.summary(),
        }
        if command == "records":
            payload["records"] = [record.as_dict() for record in self.records]
        else:
            payload["findings"] = [finding.as_dict() for finding in self.sorted_findings()]
            if include_records:
                payload["records"] = [record.as_dict() for record in self.records]
        return payload
