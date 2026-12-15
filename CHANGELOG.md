# Changelog

## 0.1.0

First release.

- Offline RFC 1035-style master zone parser: comments, multi-line parentheses, quoted
  strings with escapes, owner inheritance, `@`/relative/absolute names, unit-suffixed TTLs,
  `$ORIGIN`, `$TTL` and `$INCLUDE` (relative paths, origin override, cycle and depth
  detection).
- RDATA validation for `SOA`, `NS`, `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `PTR`, `SRV`,
  `CAA`, `DS` and `DNSKEY`; unknown types kept with a warning; invalid records reported
  and excluded from relationship checks.
- Lint rules for zone structure (missing/multiple/misplaced SOA, SOA timers, missing NS),
  CNAME exclusivity, loops and chains, NS glue at apex and delegations, stray delegation
  data, MX/SRV targets pointing at CNAMEs, dangling MX targets, duplicate records and TTL
  mismatches.
- Commands `lint FILE` (default for a bare file argument) and `records FILE`; global
  `--origin`, `--json`, `--no-color`, `--fail-on findings|errors|never`, `--version`
  accepted before or after the command; exit codes 0/1/2.
- Stable JSON output, deterministic findings with file and line, reproducible synthetic
  demo zones (`tools/make_demo.py --check`) and README drift check.
- 129 unit tests; MIT licensed.
