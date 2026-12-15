"""Command-line interface for zonelint."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__
from .lint import lint_file, records_file
from .model import ZonelintError
from .render import render_lint, render_records


def _extract_global(argv: List[str], parser: argparse.ArgumentParser) -> List[str]:
    """Allow global options before or after the command."""
    values: List[str] = []
    rest: List[str] = []
    index = 0
    while index < len(argv):
        token = argv[index]
        if token in ("--origin", "--fail-on"):
            if index + 1 >= len(argv):
                parser.error("argument {}: expected one argument".format(token))
            values.extend([token, argv[index + 1]])
            index += 2
            continue
        if token.startswith("--origin=") or token.startswith("--fail-on="):
            values.append(token)
            index += 1
            continue
        if token in ("--json", "--no-color"):
            values.append(token)
            index += 1
            continue
        rest.append(token)
        index += 1
    if rest and rest[0] not in ("lint", "records"):
        rest = ["lint"] + rest
    return values + rest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zonelint",
        description="Lint DNS master zone files offline: syntax, glue, CNAME conflicts and mail hazards.",
    )
    parser.add_argument("--version", action="version", version="zonelint {}".format(__version__))
    parser.add_argument(
        "--origin",
        default=None,
        help="initial zone origin for relative names (overridden by $ORIGIN)",
    )
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI color")
    parser.add_argument(
        "--fail-on",
        choices=("findings", "errors", "never"),
        default="findings",
        help="exit 1 on any finding (default), errors only, or never",
    )
    subparsers = parser.add_subparsers(dest="command")
    lint_parser = subparsers.add_parser("lint", help="validate a zone and print findings")
    lint_parser.add_argument("file", help="master zone file")
    records_parser = subparsers.add_parser("records", help="print normalized resource records")
    records_parser.add_argument("file", help="master zone file")
    return parser


def _use_color(args: argparse.Namespace) -> bool:
    return sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")


def main(argv: Optional[List[str]] = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    if "--version" in raw:
        print("zonelint {}".format(__version__))
        return 0
    args = parser.parse_args(_extract_global(raw, parser))
    command = args.command
    if command is None:
        parser.error("the following arguments are required: file")
    try:
        if command == "records":
            result = records_file(args.file, origin=args.origin)
        else:
            result = lint_file(args.file, origin=args.origin)
    except ZonelintError as exc:
        print("zonelint: {}".format(exc), file=sys.stderr)
        return 2

    if args.json:
        payload = result.as_dict(command, __version__)
        print(json.dumps(payload, indent=2))
    elif command == "records":
        sys.stdout.write(render_records(result))
    else:
        sys.stdout.write(render_lint(result, color=_use_color(args)))

    if command == "records":
        return 0
    if args.fail_on == "never":
        return 0
    if args.fail_on == "errors":
        return 1 if result.errors else 0
    return 1 if result.findings else 0
