from __future__ import annotations

import unittest

from tests.support import HEADER, NS, SOA, codes, findings_for, lint, minimal
from zonelint.model import Finding, ZoneResult


class ZoneStructureTests(unittest.TestCase):
    def test_clean_minimal_zone(self):
        result = lint(minimal())
        self.assertEqual(result.findings, [])
        self.assertEqual(result.score(), 100)
        self.assertEqual(result.origin, "example.test.")
        self.assertEqual(result.summary()["records"], 3)

    def test_missing_soa_with_origin(self):
        result = lint(HEADER + "www IN A 192.0.2.1\n")
        self.assertEqual(codes(result), {"missing-soa", "missing-ns"})
        error = findings_for(result, "missing-soa")[0]
        self.assertEqual(error.severity, "error")
        self.assertEqual(error.file, "test.zone")

    def test_missing_soa_without_origin(self):
        result = lint("www.example.test. 60 IN A 192.0.2.1\n", origin=None)
        self.assertEqual(codes(result), {"missing-soa"})
        self.assertIsNone(result.origin)

    def test_soa_not_first(self):
        result = lint(HEADER + "www IN A 192.0.2.1\n" + SOA + NS)
        finding = findings_for(result, "soa-not-first")[0]
        self.assertEqual(finding.severity, "error")
        self.assertEqual(finding.line, 4)
        self.assertIn("A", finding.message)

    def test_multiple_soa(self):
        result = lint(HEADER + SOA + SOA + NS)
        self.assertIn("multiple-soa", codes(result))
        self.assertNotIn("duplicate-record", codes(result))

    def test_soa_not_at_apex(self):
        body = (
            HEADER + "other.example.test. IN SOA ns1.example.test. hostmaster.example.test. "
            "1 3600 900 1209600 600\n" + NS
        )
        result = lint(body)
        finding = findings_for(result, "soa-not-apex")[0]
        self.assertEqual(finding.severity, "error")
        self.assertIn("other.example.test.", finding.message)

    def test_soa_timers_retry_too_large(self):
        body = HEADER + "@ IN SOA ns1 hostmaster 1 600 900 1209600 600\n" + NS
        result = lint(body)
        messages = [f.message for f in findings_for(result, "soa-timers")]
        self.assertEqual(len(messages), 1)
        self.assertIn("retry (900)", messages[0])
        self.assertIn("refresh (600)", messages[0])

    def test_soa_timers_expire_too_small(self):
        body = HEADER + "@ IN SOA ns1 hostmaster 1 3600 900 4000 600\n" + NS
        result = lint(body)
        messages = [f.message for f in findings_for(result, "soa-timers")]
        self.assertEqual(len(messages), 1)
        self.assertIn("expire (4000)", messages[0])
        self.assertIn("4500", messages[0])

    def test_soa_timers_ok(self):
        result = lint(minimal())
        self.assertNotIn("soa-timers", codes(result))

    def test_missing_ns(self):
        result = lint(HEADER + SOA + "ns1 IN A 192.0.2.53\n")
        self.assertEqual(codes(result), {"missing-ns"})
        finding = findings_for(result, "missing-ns")[0]
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.owner, "example.test.")


class CnameTests(unittest.TestCase):
    def test_cname_exclusive(self):
        result = lint(minimal("www IN CNAME example.test.\nwww IN A 192.0.2.1\n"))
        self.assertEqual(codes(result), {"cname-exclusive"})
        finding = findings_for(result, "cname-exclusive")[0]
        self.assertEqual(finding.severity, "error")
        self.assertEqual(finding.owner, "www.example.test.")
        self.assertIn("A", finding.message)

    def test_multiple_cname(self):
        result = lint(minimal("alias IN CNAME a\nalias IN CNAME b\n"))
        self.assertIn("multiple-cname", codes(result))
        finding = findings_for(result, "multiple-cname")[0]
        self.assertEqual(finding.line, 7)

    def test_cname_loop(self):
        result = lint(
            minimal("loop1 IN CNAME loop2.example.test.\nloop2 IN CNAME loop1.example.test.\n")
        )
        loops = findings_for(result, "cname-loop")
        self.assertEqual(len(loops), 1)
        self.assertEqual(loops[0].severity, "error")
        self.assertEqual(loops[0].owner, "loop1.example.test.")
        self.assertEqual(
            loops[0].message,
            "CNAME loop: loop1.example.test. -> loop2.example.test. -> loop1.example.test.",
        )
        self.assertEqual(len(findings_for(result, "cname-chain")), 2)

    def test_self_cname_loop(self):
        result = lint(minimal("self IN CNAME self\n"))
        loops = findings_for(result, "cname-loop")
        self.assertEqual(len(loops), 1)
        self.assertEqual(loops[0].message, "CNAME loop: self.example.test. -> self.example.test.")

    def test_cname_loop_case_insensitive(self):
        result = lint(minimal("A IN CNAME b.EXAMPLE.test.\nb IN CNAME A.example.test.\n"))
        self.assertEqual(len(findings_for(result, "cname-loop")), 1)
        self.assertEqual(findings_for(result, "cname-loop")[0].owner, "a.example.test.")

    def test_cname_chain_warning(self):
        result = lint(minimal("www IN CNAME example.test.\nold IN CNAME www.example.test.\n"))
        self.assertEqual(codes(result), {"cname-chain"})
        finding = findings_for(result, "cname-chain")[0]
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.owner, "old.example.test.")
        self.assertIn("www.example.test.", finding.message)

    def test_cname_to_external_target_no_chain(self):
        result = lint(minimal("ext IN CNAME example.test.\n"))
        self.assertEqual(codes(result), set())
        result = lint(minimal("ext IN CNAME other.test.\n"))
        self.assertEqual(codes(result), set())


class NsTests(unittest.TestCase):
    def test_apex_ns_with_glue(self):
        result = lint(minimal())
        self.assertNotIn("delegation-missing-glue", codes(result))

    def test_apex_ns_missing_glue(self):
        body = HEADER + SOA + "@ IN NS ns2.example.test.\nns1 IN A 192.0.2.53\n"
        result = lint(body)
        self.assertEqual(codes(result), {"delegation-missing-glue"})
        finding = findings_for(result, "delegation-missing-glue")[0]
        self.assertEqual(finding.severity, "error")
        self.assertIn("ns2.example.test.", finding.message)

    def test_ns_glue_can_be_aaaa(self):
        body = HEADER + SOA + "@ IN NS ns2.example.test.\nns2 IN AAAA 2001:db8::2\n"
        result = lint(body)
        self.assertNotIn("delegation-missing-glue", codes(result))

    def test_out_of_zone_ns_is_not_checked(self):
        body = HEADER + SOA + "@ IN NS ns1.other.test.\n"
        result = lint(body)
        self.assertEqual(codes(result), set())

    def test_ns_target_cname(self):
        result = lint(minimal("@ IN NS alias.example.test.\nalias IN CNAME ns1.example.test.\n"))
        self.assertIn("ns-target-cname", codes(result))
        self.assertNotIn("delegation-missing-glue", codes(result))

    def test_delegation_glue_and_extra_data(self):
        result = lint(minimal("sub IN NS ns1.sub.example.test.\nns1.sub IN A 192.0.2.60\n"))
        self.assertEqual(codes(result), set())

    def test_delegation_extra_data_warning(self):
        result = lint(
            minimal(
                'sub IN NS ns1.sub.example.test.\nns1.sub IN A 192.0.2.60\nsub IN TXT "stray"\n'
            )
        )
        self.assertEqual(codes(result), {"delegation-extra-data"})
        finding = findings_for(result, "delegation-extra-data")[0]
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.owner, "sub.example.test.")
        self.assertIn("TXT", finding.message)

    def test_ds_at_delegation_is_allowed(self):
        digest = "ab" * 32
        result = lint(
            minimal(
                "sub IN NS ns1.sub.example.test.\n"
                "ns1.sub IN A 192.0.2.60\n"
                "sub IN DS 12345 8 2 {}\n".format(digest)
            )
        )
        self.assertEqual(codes(result), set())

    def test_apex_txt_not_delegation_warning(self):
        result = lint(minimal('@ IN TXT "v=spf1 -all"\n'))
        self.assertNotIn("delegation-extra-data", codes(result))

    def test_delegation_without_glue_reports_error(self):
        result = lint(minimal("sub IN NS ns1.sub.example.test.\n"))
        self.assertEqual(codes(result), {"delegation-missing-glue"})


class MailAndServiceRuleTests(unittest.TestCase):
    def test_mx_with_ipv4_and_ipv6(self):
        result = lint(minimal("@ IN MX 10 mail.example.test.\nmail IN A 192.0.2.25\n"))
        self.assertEqual(codes(result), set())
        result = lint(minimal("@ IN MX 10 mail.example.test.\nmail IN AAAA 2001:db8::25\n"))
        self.assertEqual(codes(result), set())

    def test_dangling_mx(self):
        result = lint(minimal('@ IN MX 10 mail.example.test.\nmail IN TXT "not an address"\n'))
        self.assertEqual(codes(result), {"dangling-mx"})
        finding = findings_for(result, "dangling-mx")[0]
        self.assertEqual(finding.severity, "warning")
        self.assertIn("mail.example.test.", finding.message)

    def test_null_mx_and_external_mx(self):
        result = lint(minimal("@ IN MX 0 .\n@ IN MX 20 mail.other.test.\n"))
        self.assertEqual(codes(result), set())

    def test_mx_target_cname(self):
        result = lint(minimal("@ IN MX 10 mail.example.test.\nmail IN CNAME ns1.example.test.\n"))
        self.assertIn("mx-target-cname", codes(result))
        self.assertNotIn("dangling-mx", codes(result))

    def test_srv_target_cname(self):
        result = lint(
            minimal(
                "_sip._tcp IN SRV 10 5 5060 alias.example.test.\nalias IN CNAME ns1.example.test.\n"
            )
        )
        self.assertIn("srv-target-cname", codes(result))
        finding = findings_for(result, "srv-target-cname")[0]
        self.assertEqual(finding.severity, "error")

    def test_srv_valid_targets(self):
        result = lint(
            minimal(
                "_sip._tcp IN SRV 10 5 5060 ns1.example.test.\n"
                "_other._tcp IN SRV 0 0 0 .\n"
                "_ext._tcp IN SRV 0 0 0 sip.other.test.\n"
            )
        )
        self.assertEqual(codes(result), set())


class DuplicateAndTtlTests(unittest.TestCase):
    def test_duplicate_record(self):
        result = lint(minimal("api IN A 192.0.2.30\napi IN A 192.0.2.30\n"))
        self.assertEqual(codes(result), {"duplicate-record"})
        finding = findings_for(result, "duplicate-record")[0]
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.line, 7)
        self.assertIn("192.0.2.30", finding.message)

    def test_same_rdata_different_ttl_is_duplicate_and_mismatch(self):
        result = lint(minimal("api 60 IN A 192.0.2.30\napi 300 IN A 192.0.2.30\n"))
        self.assertEqual(codes(result), {"duplicate-record", "ttl-mismatch"})

    def test_ttl_mismatch(self):
        result = lint(minimal("api IN A 192.0.2.30\napi 300 IN A 192.0.2.31\n"))
        self.assertEqual(codes(result), {"ttl-mismatch"})
        finding = findings_for(result, "ttl-mismatch")[0]
        self.assertEqual(finding.severity, "warning")
        self.assertIn("300, 3600", finding.message)
        self.assertEqual(finding.line, 7)

    def test_same_ttl_different_owners_is_clean(self):
        result = lint(minimal("a IN A 192.0.2.30\nb IN A 192.0.2.31\n"))
        self.assertEqual(codes(result), set())

    def test_ttl_mismatch_between_types_not_reported(self):
        result = lint(minimal('api IN A 192.0.2.30\napi 300 IN TXT "x"\n'))
        self.assertEqual(codes(result), set())


class IntegrationTests(unittest.TestCase):
    def test_invalid_glue_record_does_not_count_as_glue(self):
        result = lint(minimal("bad IN A 999.1.1.1\n@ IN NS bad.example.test.\n"))
        self.assertIn("invalid-rdata", codes(result))
        self.assertIn("delegation-missing-glue", codes(result))

    def test_wildcard_record_is_allowed(self):
        result = lint(minimal("*.wild IN A 192.0.2.99\n"))
        self.assertEqual(codes(result), set())

    def test_unknown_type_warning_is_not_fatal_alone(self):
        result = lint(minimal("www IN TYPE99 abc\n"))
        self.assertEqual(codes(result), {"unknown-rr-type"})
        self.assertEqual(result.errors, 0)
        self.assertEqual(result.warnings, 1)

    def test_score_and_floor(self):
        result = lint(minimal("www IN CNAME example.test.\nwww IN A 192.0.2.1\n"))
        self.assertEqual((result.errors, result.warnings), (1, 0))
        self.assertEqual(result.score(), 88)
        synthetic = ZoneResult(file="x")
        for _ in range(10):
            synthetic.add(Finding(code="e", severity="error", message="x"))
        self.assertEqual(synthetic.score(), 0)

    def test_json_shape(self):
        result = lint(minimal())
        payload = result.as_dict("lint", "0.1.0")
        self.assertEqual(payload["command"], "lint")
        self.assertEqual(payload["version"], "0.1.0")
        self.assertEqual(payload["origin"], "example.test.")
        self.assertEqual(payload["score"], 100)
        self.assertEqual(payload["summary"]["records"], 3)
        self.assertEqual(payload["findings"], [])
        self.assertEqual(payload["records"][0]["type"], "SOA")
        records_payload = result.as_dict("records", "0.1.0")
        self.assertNotIn("findings", records_payload)
        self.assertEqual(len(records_payload["records"]), 3)

    def test_finding_ordering_errors_first(self):
        result = lint(minimal("bad IN A 999.1.1.1\napi IN A 192.0.2.1\napi IN A 192.0.2.1\n"))
        ordered = result.sorted_findings()
        severities = [finding.severity for finding in ordered]
        self.assertEqual(severities, sorted(severities, key=lambda value: value != "error"))
        self.assertEqual(ordered[0].severity, "error")

    def test_demo_example_zone_findings(self):
        from pathlib import Path

        from zonelint.lint import lint_file

        root = Path(__file__).resolve().parent.parent
        result = lint_file(str(root / "examples" / "example.zone"))
        self.assertEqual(result.errors, 5)
        self.assertEqual(result.warnings, 7)
        self.assertEqual(result.score(), 19)
        self.assertEqual(len(result.records), 21)

    def test_demo_clean_zone(self):
        from pathlib import Path

        from zonelint.lint import lint_file

        root = Path(__file__).resolve().parent.parent
        result = lint_file(str(root / "examples" / "clean.zone"))
        self.assertEqual(result.findings, [])
        self.assertEqual(result.score(), 100)


if __name__ == "__main__":
    unittest.main()
