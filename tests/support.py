from __future__ import annotations

from typing import Set

from zonelint.lint import lint_result
from zonelint.model import ZoneResult
from zonelint.parser import ZoneParser

HEADER = "$ORIGIN example.test.\n$TTL 3600\n"
SOA = "@ IN SOA ns1.example.test. hostmaster.example.test. 2026121501 3600 900 1209600 600\n"
NS = "@ IN NS ns1.example.test.\nns1 IN A 192.0.2.53\n"


def parse(body: str, origin: str = "example.test.") -> ZoneResult:
    parser = ZoneParser()
    return parser.parse_text(body, file="test.zone", origin=origin)


def lint(body: str, origin: str = "example.test.") -> ZoneResult:
    return lint_result(parse(body, origin=origin))


def minimal(extra: str = "") -> str:
    return HEADER + SOA + NS + extra


def codes(result: ZoneResult) -> Set[str]:
    return {finding.code for finding in result.findings}


def findings_for(result: ZoneResult, code: str):
    return [finding for finding in result.findings if finding.code == code]
