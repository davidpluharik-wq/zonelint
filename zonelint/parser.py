"""Reader for RFC 1035-style DNS master zone files."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .model import Finding, Record, ZonelintError, ZoneResult
from .rdata import RdataValidator, Token, parse_ttl

TYPE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*$")
UNSUPPORTED_CLASSES = {"CH", "HS", "CS", "ANY", "NONE"}
MAX_INCLUDE_DEPTH = 10


def strip_comment(line: str) -> str:
    """Remove a ``;`` comment that is outside a quoted string."""
    output: List[str] = []
    in_quote = False
    escaped = False
    for char in line:
        if in_quote:
            output.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_quote = False
            continue
        if char == '"':
            in_quote = True
            output.append(char)
        elif char == ";":
            break
        else:
            output.append(char)
    return "".join(output)


def tokenize_line(line: str) -> List[object]:
    """Split one physical line into ``Token`` objects and parenthesis markers."""
    tokens: List[object] = []
    index = 0
    length = len(line)
    while index < length:
        char = line[index]
        if char.isspace():
            index += 1
            continue
        if char in "()":
            tokens.append(char)
            index += 1
            continue
        if char == '"':
            index += 1
            buffer: List[str] = []
            closed = False
            while index < length:
                current = line[index]
                if current == "\\":
                    digits = line[index + 1 : index + 4]
                    if len(digits) == 3 and digits.isdigit():
                        buffer.append(chr(int(digits) & 0xFF))
                        index += 4
                        continue
                    if index + 1 < length:
                        buffer.append(line[index + 1])
                        index += 2
                        continue
                    raise ValueError("dangling backslash in quoted string")
                if current == '"':
                    closed = True
                    index += 1
                    break
                buffer.append(current)
                index += 1
            if not closed:
                raise ValueError("unterminated quoted string")
            tokens.append(Token("".join(buffer), True))
            continue
        start = index
        while index < length and not line[index].isspace() and line[index] not in '()"':
            index += 1
        if index == start:
            index += 1
            continue
        tokens.append(Token(line[start:index], False))
    return tokens


def normalize_name(raw: str, origin: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """Return (absolute lowercase name with trailing dot, problem)."""
    text = raw.strip()
    if not text:
        return None, "empty domain name"
    if text == "@":
        if origin is None:
            return None, "@ used without an origin"
        return origin, None
    if text == ".":
        return ".", None
    if text.endswith("."):
        absolute = text
    else:
        if origin is None:
            return None, "relative name {!r} used without an origin".format(text)
        absolute = text + "." if origin == "." else text + "." + origin
    absolute = absolute.lower()
    if absolute.startswith(".") or ".." in absolute:
        return None, "empty label in name {!r}".format(raw)
    labels = absolute[:-1].split(".")
    for index, label in enumerate(labels):
        if not label:
            return None, "empty label in name {!r}".format(raw)
        if len(label) > 63:
            return None, "label {!r} is {} characters; the limit is 63".format(label, len(label))
        if any(char.isspace() or ord(char) < 32 for char in label):
            return None, "name {!r} contains whitespace or control characters".format(raw)
        if "*" in label and (label != "*" or index != 0):
            return None, "wildcard is only allowed as the entire leftmost label in {!r}".format(raw)
    if len(absolute) - 1 > 253:
        return None, "name is {} characters; the limit is 253".format(len(absolute) - 1)
    return absolute, None


@dataclass
class _Context:
    origin: Optional[str]
    default_ttl: Optional[int]
    last_explicit_ttl: Optional[int]
    last_owner: Optional[str]


class ZoneParser:
    def __init__(self, origin: Optional[str] = None) -> None:
        self.initial_origin: Optional[str] = None
        if origin is not None:
            normalized, problem = normalize_name(origin, ".")
            if problem or normalized is None:
                raise ZonelintError("invalid --origin: {}".format(problem))
            if not origin.endswith(".") and origin != ".":
                # A bare origin such as "example.test" is treated as absolute.
                normalized, problem = normalize_name(origin + ".", ".")
                if problem or normalized is None:
                    raise ZonelintError("invalid --origin: {}".format(problem))
            self.initial_origin = normalized

    def parse_file(self, path: str, display: Optional[str] = None) -> ZoneResult:
        display_path = display if display is not None else path
        if not os.path.isfile(path):
            raise ZonelintError("cannot read {}: no such file".format(path))
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as exc:
            raise ZonelintError("cannot read {}: {}".format(path, exc)) from exc
        result = ZoneResult(file=display_path, origin=self.initial_origin)
        context = _Context(
            origin=self.initial_origin,
            default_ttl=None,
            last_explicit_ttl=None,
            last_owner=None,
        )
        stack = [os.path.realpath(path)]
        self._parse_text(result, text, path, display_path, context, stack, 0, main=True)
        return result

    def parse_text(
        self, text: str, file: str = "<string>", origin: Optional[str] = None
    ) -> ZoneResult:
        if origin is not None:
            normalized, problem = normalize_name(
                origin if origin.endswith(".") else origin + ".", "."
            )
            if problem or normalized is None:
                raise ZonelintError("invalid origin: {}".format(problem))
            initial = normalized
        else:
            initial = self.initial_origin
        result = ZoneResult(file=file, origin=initial)
        context = _Context(
            origin=initial, default_ttl=None, last_explicit_ttl=None, last_owner=None
        )
        self._parse_text(result, text, "", file, context, [], 0, main=True)
        return result

    def _parse_text(
        self,
        result: ZoneResult,
        text: str,
        path: str,
        display: str,
        context: _Context,
        stack: List[str],
        depth: int,
        main: bool,
    ) -> None:
        buffer: List[Token] = []
        buffer_line = 0
        buffer_indented = False
        paren_depth = 0

        for number, raw_line in enumerate(text.splitlines(), start=1):
            cleaned = strip_comment(raw_line)
            if not cleaned.strip() and paren_depth == 0:
                continue
            try:
                tokens = tokenize_line(cleaned)
            except ValueError as exc:
                if paren_depth == 0:
                    result.add(
                        Finding(
                            code="syntax-error",
                            severity="error",
                            message=str(exc),
                            file=display,
                            line=number if buffer_line == 0 else buffer_line,
                        )
                    )
                    buffer = []
                    buffer_line = 0
                    paren_depth = 0
                else:
                    result.add(
                        Finding(
                            code="syntax-error",
                            severity="error",
                            message=str(exc),
                            file=display,
                            line=number,
                        )
                    )
                    buffer = []
                    buffer_line = 0
                    paren_depth = 0
                continue
            if paren_depth == 0 and not buffer:
                buffer_line = number
                buffer_indented = raw_line[:1] in (" ", "\t")
            for token in tokens:
                if token == "(":
                    paren_depth += 1
                elif token == ")":
                    paren_depth -= 1
                    if paren_depth < 0:
                        result.add(
                            Finding(
                                code="syntax-error",
                                severity="error",
                                message="unexpected closing parenthesis",
                                file=display,
                                line=number,
                            )
                        )
                        paren_depth = 0
                        buffer = []
                        buffer_line = 0
                        break
                else:
                    buffer.append(token)  # type: ignore[arg-type]
            else:
                if paren_depth == 0:
                    if buffer:
                        self._handle_logical_line(
                            result,
                            buffer,
                            buffer_line,
                            buffer_indented,
                            path,
                            display,
                            context,
                            stack,
                            depth,
                            main,
                        )
                    buffer = []
                    buffer_line = 0
                    paren_depth = 0
                continue
            if paren_depth == 0:
                buffer = []
                buffer_line = 0

        if paren_depth > 0:
            result.add(
                Finding(
                    code="syntax-error",
                    severity="error",
                    message="unterminated parenthesized record",
                    file=display,
                    line=buffer_line,
                )
            )

    def _handle_logical_line(
        self,
        result: ZoneResult,
        tokens: List[Token],
        line: int,
        indented: bool,
        path: str,
        display: str,
        context: _Context,
        stack: List[str],
        depth: int,
        main: bool,
    ) -> None:
        if tokens[0].text.startswith("$") and not tokens[0].quoted:
            self._directive(result, tokens, line, path, display, context, stack, depth, main)
            return
        self._record(result, tokens, line, indented, display, context)

    def _directive(
        self,
        result: ZoneResult,
        tokens: List[Token],
        line: int,
        path: str,
        display: str,
        context: _Context,
        stack: List[str],
        depth: int,
        main: bool,
    ) -> None:
        name = tokens[0].text.upper()
        arguments = tokens[1:]
        if name == "$ORIGIN":
            if len(arguments) != 1 or arguments[0].quoted:
                result.add(
                    Finding(
                        code="syntax-error",
                        severity="error",
                        message="$ORIGIN expects exactly one unquoted domain name",
                        file=display,
                        line=line,
                    )
                )
                return
            normalized, problem = normalize_name(arguments[0].text, context.origin)
            if problem or normalized is None:
                result.add(
                    Finding(
                        code="invalid-origin",
                        severity="error",
                        message=problem or "invalid $ORIGIN",
                        file=display,
                        line=line,
                    )
                )
                return
            context.origin = normalized
            if result.origin is None and main:
                result.origin = normalized
            return
        if name == "$TTL":
            if len(arguments) != 1 or arguments[0].quoted:
                result.add(
                    Finding(
                        code="syntax-error",
                        severity="error",
                        message="$TTL expects exactly one value",
                        file=display,
                        line=line,
                    )
                )
                return
            value = parse_ttl(arguments[0].text)
            if value is None:
                result.add(
                    Finding(
                        code="invalid-ttl",
                        severity="error",
                        message="$TTL {!r} is not a valid TTL".format(arguments[0].text),
                        file=display,
                        line=line,
                    )
                )
                return
            context.default_ttl = value
            return
        if name == "$INCLUDE":
            self._include(result, arguments, line, path, display, context, stack, depth, main)
            return
        result.add(
            Finding(
                code="unknown-directive",
                severity="error",
                message="unknown directive {}".format(tokens[0].text),
                file=display,
                line=line,
            )
        )

    def _include(
        self,
        result: ZoneResult,
        arguments: List[Token],
        line: int,
        path: str,
        display: str,
        context: _Context,
        stack: List[str],
        depth: int,
        main: bool,
    ) -> None:
        if len(arguments) not in (1, 2):
            result.add(
                Finding(
                    code="syntax-error",
                    severity="error",
                    message="$INCLUDE expects a file and an optional origin",
                    file=display,
                    line=line,
                )
            )
            return
        include_name = arguments[0].text
        if not include_name:
            result.add(
                Finding(
                    code="include-error",
                    severity="error",
                    message="$INCLUDE file name is empty",
                    file=display,
                    line=line,
                )
            )
            return
        if depth + 1 > MAX_INCLUDE_DEPTH:
            result.add(
                Finding(
                    code="include-error",
                    severity="error",
                    message="$INCLUDE depth limit ({}) exceeded".format(MAX_INCLUDE_DEPTH),
                    file=display,
                    line=line,
                )
            )
            return
        if os.path.isabs(include_name):
            include_path = os.path.normpath(include_name)
        else:
            base = os.path.dirname(path)
            include_path = os.path.normpath(os.path.join(base, include_name))
        if display != path and os.path.isabs(display) is False:
            display_base = os.path.dirname(display)
            include_display = os.path.normpath(os.path.join(display_base, include_name))
        else:
            include_display = include_path
        real = os.path.realpath(include_path)
        if real in stack:
            result.add(
                Finding(
                    code="include-error",
                    severity="error",
                    message="$INCLUDE cycle detected: {}".format(include_name),
                    file=display,
                    line=line,
                )
            )
            return
        if not os.path.isfile(include_path):
            result.add(
                Finding(
                    code="include-error",
                    severity="error",
                    message="$INCLUDE file not found: {}".format(include_path),
                    file=display,
                    line=line,
                )
            )
            return
        try:
            with open(include_path, "r", encoding="utf-8", errors="replace") as handle:
                included_text = handle.read()
        except OSError as exc:
            result.add(
                Finding(
                    code="include-error",
                    severity="error",
                    message="cannot read $INCLUDE file {}: {}".format(include_path, exc),
                    file=display,
                    line=line,
                )
            )
            return
        include_origin = context.origin
        if len(arguments) == 2:
            if arguments[1].quoted:
                result.add(
                    Finding(
                        code="syntax-error",
                        severity="error",
                        message="$INCLUDE origin must not be quoted",
                        file=display,
                        line=line,
                    )
                )
                return
            normalized, problem = normalize_name(arguments[1].text, context.origin)
            if problem or normalized is None:
                result.add(
                    Finding(
                        code="invalid-origin",
                        severity="error",
                        message=problem or "invalid $INCLUDE origin",
                        file=display,
                        line=line,
                    )
                )
                return
            include_origin = normalized
        child = _Context(
            origin=include_origin,
            default_ttl=context.default_ttl,
            last_explicit_ttl=context.last_explicit_ttl,
            last_owner=None,
        )
        self._parse_text(
            result,
            included_text,
            include_path,
            include_display,
            child,
            stack + [real],
            depth + 1,
            main=False,
        )

    def _record(
        self,
        result: ZoneResult,
        tokens: List[Token],
        line: int,
        indented: bool,
        display: str,
        context: _Context,
    ) -> None:
        index = 0
        owner: Optional[str] = None
        if not indented:
            owner_token = tokens[0]
            index = 1
            if owner_token.quoted:
                result.add(
                    Finding(
                        code="invalid-name",
                        severity="error",
                        message="owner name must not be quoted",
                        file=display,
                        line=line,
                    )
                )
                return
            owner, problem = normalize_name(owner_token.text, context.origin)
            if problem or owner is None:
                code = (
                    "missing-origin" if "without an origin" in (problem or "") else "invalid-name"
                )
                result.add(
                    Finding(
                        code=code,
                        severity="error",
                        message=problem or "invalid owner name",
                        file=display,
                        line=line,
                    )
                )
                return
            context.last_owner = owner
        else:
            if context.last_owner is None:
                result.add(
                    Finding(
                        code="missing-owner",
                        severity="error",
                        message="record has no owner and no previous owner",
                        file=display,
                        line=line,
                    )
                )
                return
            owner = context.last_owner

        ttl: Optional[int] = None
        rrclass: Optional[str] = None
        for _ in range(2):
            if index >= len(tokens):
                break
            token = tokens[index]
            if token.quoted:
                break
            upper = token.text.upper()
            if ttl is None and token.text[:1].isdigit():
                parsed = parse_ttl(token.text)
                if parsed is None:
                    result.add(
                        Finding(
                            code="invalid-ttl",
                            severity="error",
                            message="TTL {!r} is invalid".format(token.text),
                            file=display,
                            line=line,
                            owner=owner,
                        )
                    )
                    return
                ttl = parsed
                index += 1
                continue
            if upper == "IN" and rrclass is None:
                rrclass = "IN"
                index += 1
                continue
            if upper in UNSUPPORTED_CLASSES and rrclass is None:
                result.add(
                    Finding(
                        code="invalid-class",
                        severity="error",
                        message="class {} is not supported; use IN".format(upper),
                        file=display,
                        line=line,
                        owner=owner,
                    )
                )
                return
            break

        if index >= len(tokens):
            result.add(
                Finding(
                    code="syntax-error",
                    severity="error",
                    message="record has no type",
                    file=display,
                    line=line,
                    owner=owner,
                )
            )
            return
        type_token = tokens[index]
        if (
            type_token.quoted
            or TYPE_RE.fullmatch(type_token.text) is None
            or type_token.text.upper() in UNSUPPORTED_CLASSES | {"IN"}
        ):
            result.add(
                Finding(
                    code="syntax-error",
                    severity="error",
                    message="invalid record type {!r}".format(type_token.text),
                    file=display,
                    line=line,
                    owner=owner,
                )
            )
            return
        rtype = type_token.text.upper()
        rdata_tokens = tokens[index + 1 :]

        if ttl is not None:
            context.last_explicit_ttl = ttl
            effective_ttl = ttl
        elif context.default_ttl is not None:
            effective_ttl = context.default_ttl
        elif context.last_explicit_ttl is not None:
            effective_ttl = context.last_explicit_ttl
        else:
            result.add(
                Finding(
                    code="missing-ttl",
                    severity="error",
                    message="record has no TTL and no $TTL directive is in effect",
                    file=display,
                    line=line,
                    owner=owner,
                )
            )
            return

        def resolver(raw: str) -> Tuple[Optional[str], Optional[str]]:
            return normalize_name(raw, context.origin)

        validator = RdataValidator(resolver)
        validation = validator.validate(rtype, rdata_tokens)
        for item in validator.findings:
            result.add(
                Finding(
                    code=item["code"],
                    severity=item["severity"],
                    message=item["message"],
                    file=display,
                    line=line,
                    owner=owner,
                )
            )
        if validation.data is None:
            return
        result.records.append(
            Record(
                owner=owner,
                ttl=effective_ttl,
                rrclass=rrclass or "IN",
                rtype=rtype,
                rdata=validation.display,
                data=validation.data,
                file=display,
                line=line,
            )
        )
