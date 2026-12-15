"""Zone-wide lint rules for record relationships and mail/delegation hazards."""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, List, Optional, Set, Tuple

from .model import Finding, Record, ZoneResult
from .parser import ZoneParser


def lint_result(result: ZoneResult) -> ZoneResult:
    records = result.records
    findings: List[Finding] = []

    def add(
        code: str,
        severity: str,
        message: str,
        record: Optional[Record] = None,
        file: str = "",
        line: int = 0,
        owner: str = "",
    ) -> None:
        if record is not None:
            file = record.file
            line = record.line
            owner = record.owner
        findings.append(
            Finding(
                code=code,
                severity=severity,
                message=message,
                file=file,
                line=line,
                owner=owner,
            )
        )

    by_owner: Dict[str, Dict[str, List[Record]]] = defaultdict(lambda: defaultdict(list))
    for record in records:
        by_owner[record.owner][record.rtype].append(record)

    soa_records = [record for record in records if record.rtype == "SOA"]
    if not soa_records:
        add("missing-soa", "error", "zone has no SOA record", file=result.file)
    else:
        first_soa = soa_records[0]
        if records[0] is not first_soa:
            add(
                "soa-not-first",
                "error",
                "SOA must be the first record; first record is {} {}".format(
                    records[0].rtype, records[0].owner
                ),
                record=first_soa,
            )
        if len(soa_records) > 1:
            add(
                "multiple-soa",
                "error",
                "zone has {} SOA records; exactly one is allowed".format(len(soa_records)),
                record=soa_records[1],
            )
        if result.origin is not None and first_soa.owner != result.origin:
            add(
                "soa-not-apex",
                "error",
                "SOA owner {} is not the zone apex {}".format(first_soa.owner, result.origin),
                record=first_soa,
            )
        refresh = first_soa.data.get("refresh", 0)
        retry = first_soa.data.get("retry", 0)
        expire = first_soa.data.get("expire", 0)
        if retry >= refresh:
            add(
                "soa-timers",
                "warning",
                "SOA retry ({}) should be less than refresh ({})".format(retry, refresh),
                record=first_soa,
            )
        if expire < refresh + retry:
            add(
                "soa-timers",
                "warning",
                "SOA expire ({}) should be at least refresh + retry ({})".format(
                    expire, refresh + retry
                ),
                record=first_soa,
            )

    zone_apex: Optional[str] = result.origin
    if zone_apex is None and soa_records:
        zone_apex = soa_records[0].owner

    def in_zone(name: str) -> bool:
        if zone_apex is None or zone_apex == ".":
            return True
        return name == zone_apex or name.endswith("." + zone_apex)

    if zone_apex is not None:
        if not by_owner.get(zone_apex, {}).get("NS"):
            add(
                "missing-ns",
                "warning",
                "zone apex {} has no NS records".format(zone_apex),
                file=result.file,
                owner=zone_apex,
            )

    cname_records: Dict[str, Record] = {}
    for owner in sorted(by_owner):
        types = by_owner[owner]
        cnames = types.get("CNAME", [])
        if not cnames:
            continue
        cname_records[owner] = cnames[0]
        if len(cnames) > 1:
            add(
                "multiple-cname",
                "error",
                "owner {} has {} CNAME records; only one is allowed".format(owner, len(cnames)),
                record=cnames[1],
            )
        others = sorted(rtype for rtype in types if rtype != "CNAME")
        if others:
            add(
                "cname-exclusive",
                "error",
                "CNAME at {} coexists with {}".format(owner, ", ".join(others)),
                record=cnames[0],
            )

    cname_target = {owner: record.data["target"] for owner, record in cname_records.items()}
    reported_loops: Set[frozenset] = set()
    in_loop: Set[str] = set()
    for start in sorted(cname_target):
        chain: List[str] = []
        positions: Dict[str, int] = {}
        node = start
        while node in cname_target and node not in positions:
            positions[node] = len(chain)
            chain.append(node)
            node = cname_target[node]
        if node in positions:
            cycle = chain[positions[node] :]
            key = frozenset(cycle)
            if key not in reported_loops:
                reported_loops.add(key)
                in_loop.update(cycle)
                canonical = min(cycle)
                pivot = cycle.index(canonical)
                ordered = cycle[pivot:] + cycle[:pivot]
                add(
                    "cname-loop",
                    "error",
                    "CNAME loop: {}".format(" -> ".join(ordered + [ordered[0]])),
                    record=cname_records[canonical],
                )

    for owner in sorted(cname_target):
        target = cname_target[owner]
        if target in cname_target:
            add(
                "cname-chain",
                "warning",
                "CNAME target {} is itself a CNAME".format(target),
                record=cname_records[owner],
            )

    for record in records:
        if record.rtype != "NS":
            continue
        target = record.data["target"]
        if target == "." or not in_zone(target):
            continue
        if target in cname_records:
            add(
                "ns-target-cname",
                "error",
                "NS target {} is a CNAME".format(target),
                record=record,
            )
        elif not by_owner.get(target, {}).get("A") and not by_owner.get(target, {}).get("AAAA"):
            add(
                "delegation-missing-glue",
                "error",
                "NS target {} has no A/AAAA glue in the zone".format(target),
                record=record,
            )

    if zone_apex is not None:
        for owner in sorted(by_owner):
            types = by_owner[owner]
            if owner == zone_apex or "NS" not in types:
                continue
            extra = sorted(rtype for rtype in types if rtype not in ("NS", "DS"))
            if extra:
                candidates = [record for rtype in extra for record in types[rtype]]
                first = min(candidates, key=lambda record: (record.file, record.line))
                add(
                    "delegation-extra-data",
                    "warning",
                    "delegation point {} also has {}".format(owner, ", ".join(extra)),
                    record=first,
                )

    for record in records:
        if record.rtype != "MX":
            continue
        exchange = record.data["exchange"]
        if exchange == "." or not in_zone(exchange):
            continue
        if exchange in cname_records:
            add(
                "mx-target-cname",
                "error",
                "MX exchange {} is a CNAME".format(exchange),
                record=record,
            )
        elif not by_owner.get(exchange, {}).get("A") and not by_owner.get(exchange, {}).get("AAAA"):
            add(
                "dangling-mx",
                "warning",
                "MX exchange {} has no A/AAAA record".format(exchange),
                record=record,
            )

    for record in records:
        if record.rtype != "SRV":
            continue
        target = record.data["target"]
        if target != "." and in_zone(target) and target in cname_records:
            add(
                "srv-target-cname",
                "error",
                "SRV target {} is a CNAME".format(target),
                record=record,
            )

    duplicate_groups: Dict[Tuple[str, str, str], List[Record]] = defaultdict(list)
    for record in records:
        if record.rtype == "SOA":
            continue
        duplicate_groups[(record.owner, record.rtype, record.rdata)].append(record)
    for key in sorted(duplicate_groups):
        group = duplicate_groups[key]
        if len(group) > 1:
            add(
                "duplicate-record",
                "warning",
                "duplicate {} record for {}: {}".format(key[1], key[0], key[2]),
                record=group[1],
            )

    ttl_groups: Dict[Tuple[str, str], List[Record]] = defaultdict(list)
    for record in records:
        if record.rtype == "SOA":
            continue
        ttl_groups[(record.owner, record.rtype)].append(record)
    for key in sorted(ttl_groups):
        group = ttl_groups[key]
        distinct = sorted({record.ttl for record in group})
        if len(distinct) > 1:
            differing = next(record for record in group if record.ttl != group[0].ttl)
            add(
                "ttl-mismatch",
                "warning",
                "{} {} records use multiple TTLs: {}".format(
                    key[0], key[1], ", ".join(str(ttl) for ttl in distinct)
                ),
                record=differing,
            )

    result.findings.extend(findings)
    return result


def lint_file(path: str, origin: Optional[str] = None) -> ZoneResult:
    parser = ZoneParser(origin=origin)
    return lint_result(parser.parse_file(path))


def records_file(path: str, origin: Optional[str] = None) -> ZoneResult:
    parser = ZoneParser(origin=origin)
    return parser.parse_file(path)
