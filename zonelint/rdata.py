"""RDATA parsing and validation for the record types zonelint understands."""

from __future__ import annotations

import base64
import ipaddress
import re
from typing import Any, Dict, List, Optional

TTL_PART_RE = re.compile(r"([0-9]+)([smhdw]?)", re.IGNORECASE)
TTL_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")
CAA_TAG_RE = re.compile(r"^[A-Za-z0-9]+$")
BASE64_RE = re.compile(r"^[A-Za-z0-9+/=]+$")

KNOWN_TYPES = {
    "SOA",
    "NS",
    "A",
    "AAAA",
    "CNAME",
    "MX",
    "TXT",
    "PTR",
    "SRV",
    "CAA",
    "DS",
    "DNSKEY",
}


class Token:
    """A whitespace-separated token plus whether it was quoted in the source."""

    __slots__ = ("text", "quoted")

    def __init__(self, text: str, quoted: bool = False) -> None:
        self.text = text
        self.quoted = quoted

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return "Token({!r}, quoted={!r})".format(self.text, self.quoted)


class Validation:
    """Outcome of validating one record's RDATA."""

    __slots__ = ("data", "display", "findings")

    def __init__(self, data: Optional[Dict[str, Any]], display: str, findings: List[dict]):
        self.data = data
        self.display = display
        self.findings = findings


def parse_ttl(text: str) -> Optional[int]:
    """Parse a TTL such as ``3600``, ``1h`` or ``1h30m``; return None when invalid."""
    if not text:
        return None
    value = text.strip()
    if not value:
        return None
    matches = list(TTL_PART_RE.finditer(value))
    if not matches:
        return None
    position = 0
    total = 0
    for match in matches:
        if match.start() != position:
            return None
        position = match.end()
        number, unit = match.group(1), match.group(2).lower()
        if len(matches) > 1 and unit == "":
            return None
        total += int(number) * TTL_UNITS[unit]
    if position != len(value):
        return None
    if total < 0 or total > 4294967295:
        return None
    return total


def _uint(text: str, maximum: int) -> Optional[int]:
    if not text.isdigit():
        return None
    value = int(text)
    if value < 0 or value > maximum:
        return None
    return value


def _quote_string(text: str) -> str:
    output = []
    for char in text:
        if char in ('"', "\\"):
            output.append("\\" + char)
        elif 32 <= ord(char) < 127:
            output.append(char)
        else:
            output.append("\\{:03d}".format(ord(char) & 0xFF))
    return '"' + "".join(output) + '"'


class RdataValidator:
    def __init__(self, normalize_name, in_zone=None):
        self.normalize_name = normalize_name
        self.in_zone = in_zone or (lambda name: True)
        self.findings: List[dict] = []

    def _error(self, message: str) -> None:
        self.findings.append({"code": "invalid-rdata", "severity": "error", "message": message})

    def _warning(self, code: str, message: str) -> None:
        self.findings.append({"code": code, "severity": "warning", "message": message})

    def _name(self, token: Token, field: str, allow_root: bool = False) -> Optional[str]:
        if token.quoted:
            self._error("{} must be a domain name, not a quoted string".format(field))
            return None
        normalized, problem = self.normalize_name(token.text)
        if problem:
            self._error("{}: {}".format(field, problem))
            return None
        if normalized == "." and not allow_root:
            self._error("{} must not be the root name".format(field))
            return None
        return normalized

    def validate(self, rtype: str, tokens: List[Token]) -> Validation:
        if not tokens:
            self._error("{} record has no RDATA".format(rtype))
            return Validation(None, "", self.findings)
        method = getattr(self, "_" + rtype.lower(), None)
        if method is None:
            self._warning(
                "unknown-rr-type", "unknown record type {}; RDATA not validated".format(rtype)
            )
            display = " ".join(
                _quote_string(token.text) if token.quoted else token.text for token in tokens
            )
            return Validation({"raw": [token.text for token in tokens]}, display, self.findings)
        return method(tokens)

    def _soa(self, tokens: List[Token]) -> Validation:
        if len(tokens) != 7:
            self._error("SOA expects 7 fields (mname rname serial refresh retry expire minimum)")
            return Validation(None, "", self.findings)
        mname = self._name(tokens[0], "SOA mname")
        rname = self._name(tokens[1], "SOA rname")
        serial = _uint(tokens[2].text, 4294967295)
        if serial is None:
            self._error("SOA serial {!r} is not an unsigned 32-bit integer".format(tokens[2].text))
        timers: List[int] = []
        timers_ok = True
        for label, token in zip(("refresh", "retry", "expire", "minimum"), tokens[3:7]):
            value = parse_ttl(token.text)
            if value is None or value > 4294967295:
                self._error("SOA {} {!r} is not a valid duration".format(label, token.text))
                timers.append(0)
                timers_ok = False
            else:
                timers.append(value)
        if mname is None or rname is None or serial is None or not timers_ok:
            return Validation(None, "", self.findings)
        data = {
            "mname": mname,
            "rname": rname,
            "serial": serial,
            "refresh": timers[0],
            "retry": timers[1],
            "expire": timers[2],
            "minimum": timers[3],
        }
        display = "{} {} {} {} {} {} {}".format(
            mname, rname, serial, timers[0], timers[1], timers[2], timers[3]
        )
        return Validation(data, display, self.findings)

    def _single_name(self, rtype: str, tokens: List[Token], allow_root: bool = False) -> Validation:
        if len(tokens) != 1:
            self._error("{} expects exactly one domain name".format(rtype))
            return Validation(None, "", self.findings)
        name = self._name(tokens[0], rtype, allow_root=allow_root)
        if name is None:
            return Validation(None, "", self.findings)
        return Validation({"target": name}, name, self.findings)

    def _ns(self, tokens: List[Token]) -> Validation:
        return self._single_name("NS", tokens)

    def _cname(self, tokens: List[Token]) -> Validation:
        return self._single_name("CNAME", tokens)

    def _ptr(self, tokens: List[Token]) -> Validation:
        return self._single_name("PTR", tokens)

    def _a(self, tokens: List[Token]) -> Validation:
        if len(tokens) != 1:
            self._error("A expects exactly one IPv4 address")
            return Validation(None, "", self.findings)
        try:
            address = ipaddress.IPv4Address(tokens[0].text)
        except ValueError:
            self._error("A: {!r} is not an IPv4 address".format(tokens[0].text))
            return Validation(None, "", self.findings)
        return Validation({"address": str(address)}, str(address), self.findings)

    def _aaaa(self, tokens: List[Token]) -> Validation:
        if len(tokens) != 1:
            self._error("AAAA expects exactly one IPv6 address")
            return Validation(None, "", self.findings)
        try:
            address = ipaddress.IPv6Address(tokens[0].text)
        except ValueError:
            self._error("AAAA: {!r} is not an IPv6 address".format(tokens[0].text))
            return Validation(None, "", self.findings)
        return Validation({"address": str(address)}, str(address), self.findings)

    def _mx(self, tokens: List[Token]) -> Validation:
        if len(tokens) != 2:
            self._error("MX expects preference and exchange")
            return Validation(None, "", self.findings)
        preference = _uint(tokens[0].text, 65535)
        if preference is None:
            self._error("MX preference {!r} is not 0..65535".format(tokens[0].text))
        exchange = self._name(tokens[1], "MX exchange", allow_root=True)
        if preference is None or exchange is None:
            return Validation(None, "", self.findings)
        return Validation(
            {"preference": preference, "exchange": exchange},
            "{} {}".format(preference, exchange),
            self.findings,
        )

    def _srv(self, tokens: List[Token]) -> Validation:
        if len(tokens) != 4:
            self._error("SRV expects priority weight port target")
            return Validation(None, "", self.findings)
        numbers: List[int] = []
        for label, token in zip(("priority", "weight", "port"), tokens[:3]):
            value = _uint(token.text, 65535)
            if value is None:
                self._error("SRV {} {!r} is not 0..65535".format(label, token.text))
            numbers.append(value if value is not None else 0)
        target = self._name(tokens[3], "SRV target", allow_root=True)
        if target is None or any(_uint(token.text, 65535) is None for token in tokens[:3]):
            return Validation(None, "", self.findings)
        data = {
            "priority": numbers[0],
            "weight": numbers[1],
            "port": numbers[2],
            "target": target,
        }
        return Validation(
            data,
            "{} {} {} {}".format(numbers[0], numbers[1], numbers[2], target),
            self.findings,
        )

    def _txt(self, tokens: List[Token]) -> Validation:
        strings: List[str] = []
        for token in tokens:
            if len(token.text.encode("utf-8")) > 255:
                self.findings.append(
                    {
                        "code": "txt-string-too-long",
                        "severity": "error",
                        "message": "TXT string is {} bytes; the limit is 255".format(
                            len(token.text.encode("utf-8"))
                        ),
                    }
                )
            strings.append(token.text)
        display = " ".join(_quote_string(text) for text in strings)
        return Validation({"strings": strings}, display, self.findings)

    def _caa(self, tokens: List[Token]) -> Validation:
        if len(tokens) != 3:
            self._error("CAA expects flags tag value")
            return Validation(None, "", self.findings)
        flags = _uint(tokens[0].text, 255)
        if flags is None:
            self._error("CAA flags {!r} is not 0..255".format(tokens[0].text))
        tag = tokens[1].text
        if CAA_TAG_RE.fullmatch(tag) is None:
            self._error("CAA tag {!r} must be alphanumeric".format(tag))
        if flags is None or CAA_TAG_RE.fullmatch(tag) is None:
            return Validation(None, "", self.findings)
        value = tokens[2].text
        return Validation(
            {"flags": flags, "tag": tag, "value": value},
            "{} {} {}".format(flags, tag, _quote_string(value)),
            self.findings,
        )

    def _ds(self, tokens: List[Token]) -> Validation:
        if len(tokens) < 4:
            self._error("DS expects keytag algorithm digesttype digest")
            return Validation(None, "", self.findings)
        keytag = _uint(tokens[0].text, 65535)
        algorithm = _uint(tokens[1].text, 255)
        digest_type = _uint(tokens[2].text, 255)
        digest = "".join(token.text for token in tokens[3:])
        if keytag is None:
            self._error("DS keytag {!r} is not 0..65535".format(tokens[0].text))
        if algorithm is None:
            self._error("DS algorithm {!r} is not 0..255".format(tokens[1].text))
        if digest_type is None:
            self._error("DS digest type {!r} is not 0..255".format(tokens[2].text))
        if HEX_RE.fullmatch(digest) is None or len(digest) % 2 != 0:
            self._error("DS digest is not an even-length hex string")
            digest_ok = False
        else:
            digest_ok = True
            expected = {1: 40, 2: 64, 4: 96}.get(digest_type or -1)
            if expected is not None and len(digest) != expected:
                self._error(
                    "DS digest for type {} must be {} hex characters, found {}".format(
                        digest_type, expected, len(digest)
                    )
                )
                digest_ok = False
        if keytag is None or algorithm is None or digest_type is None or not digest_ok:
            return Validation(None, "", self.findings)
        uppercase = digest.upper()
        data = {
            "keytag": keytag,
            "algorithm": algorithm,
            "digest_type": digest_type,
            "digest": uppercase,
        }
        return Validation(
            data,
            "{} {} {} {}".format(keytag, algorithm, digest_type, uppercase),
            self.findings,
        )

    def _dnskey(self, tokens: List[Token]) -> Validation:
        if len(tokens) < 4:
            self._error("DNSKEY expects flags protocol algorithm public key")
            return Validation(None, "", self.findings)
        flags = _uint(tokens[0].text, 65535)
        protocol = _uint(tokens[1].text, 255)
        algorithm = _uint(tokens[2].text, 255)
        if flags is None:
            self._error("DNSKEY flags {!r} is not 0..65535".format(tokens[0].text))
        if protocol is None:
            self._error("DNSKEY protocol {!r} is not 0..255".format(tokens[1].text))
        if algorithm is None:
            self._error("DNSKEY algorithm {!r} is not 0..255".format(tokens[2].text))
        key_tokens: List[str] = []
        for token in tokens[3:]:
            if BASE64_RE.fullmatch(token.text) is None or len(token.text) % 4 == 1:
                self._error("DNSKEY public key contains invalid base64 data")
                return Validation(None, "", self.findings)
            key_tokens.append(token.text)
        if flags is None or protocol is None or algorithm is None:
            return Validation(None, "", self.findings)
        joined = "".join(key_tokens)
        try:
            base64.b64decode(joined, validate=True)
        except Exception:
            self._error("DNSKEY public key is not valid base64")
            return Validation(None, "", self.findings)
        display = "{} {} {} {}".format(flags, protocol, algorithm, joined)
        data = {
            "flags": flags,
            "protocol": protocol,
            "algorithm": algorithm,
            "key": joined,
        }
        return Validation(data, display, self.findings)
