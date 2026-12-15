from __future__ import annotations

import unittest

from tests.support import codes, parse
from zonelint.rdata import parse_ttl


def one(rtype: str, rdata: str):
    result = parse("$ORIGIN example.test.\n$TTL 3600\nwww IN {} {}\n".format(rtype, rdata))
    return result


class TtlParseTests(unittest.TestCase):
    def test_valid_values(self):
        self.assertEqual(parse_ttl("0"), 0)
        self.assertEqual(parse_ttl("3600"), 3600)
        self.assertEqual(parse_ttl("1h"), 3600)
        self.assertEqual(parse_ttl("1h30m"), 5400)
        self.assertEqual(parse_ttl("1w2d3h4m5s"), 788645)
        self.assertEqual(parse_ttl("1H"), 3600)

    def test_invalid_values(self):
        for value in ("", "abc", "1x", "1h30", "999999999999", "-1", "1.5h"):
            with self.subTest(value=value):
                self.assertIsNone(parse_ttl(value))


class SoaTests(unittest.TestCase):
    def test_valid_soa(self):
        result = one("SOA", "ns1.example.test. hostmaster.example.test. 2026121501 1h 15m 2w 10m")
        self.assertEqual(codes(result), set())
        record = result.records[0]
        self.assertEqual(record.data["serial"], 2026121501)
        self.assertEqual(record.data["refresh"], 3600)
        self.assertEqual(record.data["retry"], 900)
        self.assertEqual(record.data["expire"], 1209600)
        self.assertEqual(record.data["minimum"], 600)
        self.assertEqual(
            record.rdata,
            "ns1.example.test. hostmaster.example.test. 2026121501 3600 900 1209600 600",
        )

    def test_soa_relative_names_and_at_rname(self):
        result = one("SOA", "ns1 hostmaster 1 2 3 4 5")
        self.assertEqual(result.records[0].data["mname"], "ns1.example.test.")
        self.assertEqual(result.records[0].data["rname"], "hostmaster.example.test.")

    def test_soa_field_count(self):
        self.assertIn("invalid-rdata", codes(one("SOA", "ns1. hostmaster. 1 2 3 4")))
        self.assertIn("invalid-rdata", codes(one("SOA", "ns1. hostmaster. 1 2 3 4 5 6")))

    def test_soa_invalid_numbers(self):
        for rdata in (
            "ns1. hostmaster. serial 2 3 4 5",
            "ns1. hostmaster. 4294967296 2 3 4 5",
            "ns1. hostmaster. 1 bad 3 4 5",
            "ns1. hostmaster. 1 2 3 4 999999999999",
        ):
            with self.subTest(rdata=rdata):
                result = one("SOA", rdata)
                self.assertIn("invalid-rdata", codes(result))
                self.assertEqual(result.records, [])


class AddressTests(unittest.TestCase):
    def test_a_and_aaaa_valid(self):
        a_result = one("A", "192.0.2.1")
        self.assertEqual(a_result.records[0].data["address"], "192.0.2.1")
        aaaa_result = one("AAAA", "2001:0db8:0000:0000:0000:0000:0000:0001")
        self.assertEqual(aaaa_result.records[0].data["address"], "2001:db8::1")
        self.assertEqual(aaaa_result.records[0].rdata, "2001:db8::1")

    def test_addresses_invalid(self):
        cases = (
            ("A", "192.0.2.999"),
            ("A", "2001:db8::1"),
            ("A", "192.0.2.1 extra"),
            ("A", ""),
            ("AAAA", "192.0.2.1"),
            ("AAAA", "2001:db8:::1"),
            ("AAAA", "2001:db8::1 extra"),
        )
        for rtype, rdata in cases:
            with self.subTest(rtype=rtype, rdata=rdata):
                result = one(rtype, rdata)
                self.assertIn("invalid-rdata", codes(result))
                self.assertEqual(result.records, [])


class NameTargetTests(unittest.TestCase):
    def test_ns_cname_ptr(self):
        for rtype in ("NS", "CNAME", "PTR"):
            with self.subTest(rtype=rtype):
                result = one(rtype, "target")
                self.assertEqual(result.records[0].rdata, "target.example.test.")
                self.assertEqual(result.records[0].data["target"], "target.example.test.")

    def test_name_targets_invalid(self):
        for rtype in ("NS", "CNAME", "PTR"):
            with self.subTest(rtype=rtype):
                self.assertIn("invalid-rdata", codes(one(rtype, "a. b.")))
                self.assertIn("invalid-rdata", codes(one(rtype, ".")))
                self.assertIn("invalid-rdata", codes(one(rtype, '"quoted.example.test."')))
                self.assertIn("invalid-rdata", codes(one(rtype, "bad..name.")))


class MailAndServiceTests(unittest.TestCase):
    def test_mx_valid_and_null_mx(self):
        result = one("MX", "10 mail.example.test.")
        self.assertEqual(
            result.records[0].data, {"preference": 10, "exchange": "mail.example.test."}
        )
        result = one("MX", "0 .")
        self.assertEqual(result.records[0].data["exchange"], ".")

    def test_mx_invalid(self):
        for rdata in ("70000 mail.", "x mail.", "10", "10 mail. extra", "10 bad..name."):
            with self.subTest(rdata=rdata):
                result = one("MX", rdata)
                self.assertIn("invalid-rdata", codes(result))
                self.assertEqual(result.records, [])

    def test_srv_valid_and_root_target(self):
        result = one("SRV", "10 5 5060 sip.example.test.")
        self.assertEqual(
            result.records[0].data,
            {"priority": 10, "weight": 5, "port": 5060, "target": "sip.example.test."},
        )
        self.assertEqual(result.records[0].rdata, "10 5 5060 sip.example.test.")
        result = one("SRV", "0 0 0 .")
        self.assertEqual(result.records[0].data["target"], ".")

    def test_srv_invalid(self):
        for rdata in (
            "10 5 5060",
            "70000 5 5060 sip.",
            "10 x 5060 sip.",
            "10 5 70000 sip.",
            "10 5 5060 bad..name.",
        ):
            with self.subTest(rdata=rdata):
                result = one("SRV", rdata)
                self.assertIn("invalid-rdata", codes(result))
                self.assertEqual(result.records, [])


class TxtTests(unittest.TestCase):
    def test_txt_single_and_multiple(self):
        result = one("TXT", '"v=spf1 -all" "second"')
        self.assertEqual(result.records[0].data["strings"], ["v=spf1 -all", "second"])
        self.assertEqual(result.records[0].rdata, '"v=spf1 -all" "second"')

    def test_txt_unquoted_and_empty_quoted(self):
        result = one("TXT", "plain")
        self.assertEqual(result.records[0].data["strings"], ["plain"])
        result = one("TXT", '""')
        self.assertEqual(result.records[0].data["strings"], [""])

    def test_txt_too_long(self):
        result = one("TXT", '"' + "a" * 256 + '"')
        self.assertEqual(codes(result), {"txt-string-too-long"})
        self.assertEqual(result.findings[0].severity, "error")
        self.assertEqual(result.records[0].data["strings"], ["a" * 256])

    def test_txt_missing_rdata(self):
        result = one("TXT", "")
        self.assertEqual(codes(result), {"invalid-rdata"})


class CaaTests(unittest.TestCase):
    def test_valid_caa(self):
        result = one("CAA", '0 issue "letsencrypt.org"')
        self.assertEqual(
            result.records[0].data, {"flags": 0, "tag": "issue", "value": "letsencrypt.org"}
        )
        self.assertEqual(result.records[0].rdata, '0 issue "letsencrypt.org"')
        result = one("CAA", "128 iodef mailto:security@example.test.")
        self.assertEqual(result.records[0].data["tag"], "iodef")

    def test_invalid_caa(self):
        for rdata in (
            "0 issue",
            '256 issue "x"',
            '0 bad-tag "x"',
            '0 issue "x" extra',
            'x issue "x"',
        ):
            with self.subTest(rdata=rdata):
                result = one("CAA", rdata)
                self.assertIn("invalid-rdata", codes(result))
                self.assertEqual(result.records, [])


class DsTests(unittest.TestCase):
    DIGEST = "ABCDEF0123456789" * 4  # 64 hex characters

    def test_valid_ds_sha256_single_and_split(self):
        result = one("DS", "12345 8 2 " + self.DIGEST)
        self.assertEqual(result.records[0].data["digest_type"], 2)
        self.assertEqual(result.records[0].rdata, "12345 8 2 " + self.DIGEST)
        split = " ".join(self.DIGEST[index : index + 16] for index in range(0, 64, 16))
        result = one("DS", "12345 8 2 " + split)
        self.assertEqual(result.records[0].data["digest"], self.DIGEST)

    def test_ds_lowercase_normalized(self):
        result = one("DS", "12345 8 2 " + self.DIGEST.lower())
        self.assertEqual(result.records[0].data["digest"], self.DIGEST)

    def test_ds_invalid(self):
        cases = (
            "12345 8 2 " + self.DIGEST[:-2],
            "12345 8 2 " + "ZZ" * 32,
            "12345 8 2 ABC",
            "70000 8 2 " + self.DIGEST,
            "12345 300 2 " + self.DIGEST,
            "12345 8 x " + self.DIGEST,
            "12345 8 2",
            "12345 8 1 " + self.DIGEST,
        )
        for rdata in cases:
            with self.subTest(rdata=rdata):
                result = one("DS", rdata)
                self.assertIn("invalid-rdata", codes(result))
                self.assertEqual(result.records, [])


class DnskeyTests(unittest.TestCase):
    KEY = "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3"

    def test_valid_dnskey(self):
        result = one("DNSKEY", "257 3 13 " + self.KEY[:20] + " " + self.KEY[20:])
        self.assertEqual(result.records[0].data["flags"], 257)
        self.assertEqual(result.records[0].data["protocol"], 3)
        self.assertEqual(result.records[0].data["algorithm"], 13)
        self.assertEqual(result.records[0].data["key"], self.KEY)
        self.assertEqual(result.records[0].rdata, "257 3 13 " + self.KEY)

    def test_invalid_dnskey(self):
        for rdata in (
            "257 3 13",
            "70000 3 13 " + self.KEY,
            "257 300 13 " + self.KEY,
            "257 3 300 " + self.KEY,
            "257 3 13 not-base64!",
            "257 3 13 A",
        ):
            with self.subTest(rdata=rdata):
                result = one("DNSKEY", rdata)
                self.assertIn("invalid-rdata", codes(result))
                self.assertEqual(result.records, [])


if __name__ == "__main__":
    unittest.main()
