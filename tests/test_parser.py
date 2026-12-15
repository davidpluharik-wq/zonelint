from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from tests.support import HEADER, NS, SOA, codes, parse
from zonelint.model import ZonelintError
from zonelint.parser import ZoneParser, normalize_name, strip_comment, tokenize_line


class HelperTests(unittest.TestCase):
    def test_strip_comment_outside_quotes(self):
        self.assertEqual(strip_comment("a b ; trailing"), "a b ")
        self.assertEqual(strip_comment('txt "a;b" ; trailing'), 'txt "a;b" ')

    def test_tokenize_quotes_parens_and_escapes(self):
        tokens = tokenize_line('( "a b" "q\\"x" "n\\065" plain ) ; c')
        self.assertEqual(tokens[0], "(")
        self.assertEqual(tokens[1].text, "a b")
        self.assertTrue(tokens[1].quoted)
        self.assertEqual(tokens[2].text, 'q"x')
        self.assertEqual(tokens[3].text, "nA")
        self.assertEqual(tokens[4].text, "plain")
        self.assertEqual(tokens[5], ")")

    def test_tokenizer_errors(self):
        with self.assertRaises(ValueError):
            tokenize_line('"unterminated')
        with self.assertRaises(ValueError):
            tokenize_line('"dangling\\')

    def test_normalize_name_rules(self):
        self.assertEqual(normalize_name("@", "example.test.")[0], "example.test.")
        self.assertEqual(normalize_name("WWW", "example.test.")[0], "www.example.test.")
        self.assertEqual(normalize_name("a.b", "example.test.")[0], "a.b.example.test.")
        self.assertEqual(normalize_name("A.B.", "example.test.")[0], "a.b.")
        self.assertEqual(normalize_name(".", None)[0], ".")
        self.assertEqual(normalize_name("*.example.test.", None)[0], "*.example.test.")
        for raw in ("", "a.*.example.test.", "a..b.", "bad name."):
            with self.subTest(raw=raw):
                self.assertIsNotNone(normalize_name(raw, "example.test.")[1])
        self.assertIsNone(normalize_name("rel", None)[0])
        self.assertIsNone(normalize_name("@", None)[0])

    def test_name_length_limits(self):
        label = "a" * 64
        self.assertIn("63", normalize_name(label + ".example.test.", None)[1])
        long_name = ("a" * 60 + ".") * 4 + "example.test."
        self.assertIn("253", normalize_name(long_name, None)[1])
        self.assertIsNone(normalize_name(("a" * 63 + ".") * 3 + "example.test.", None)[1])


class OriginAndTTLTests(unittest.TestCase):
    def test_relative_and_absolute_owners_and_inheritance(self):
        result = parse(
            HEADER
            + "@ IN SOA ns1 hostmaster 1 3600 900 1209600 600\n"
            + "  IN NS ns1\n"
            + "ns1 IN A 192.0.2.1\n"
            + "  IN AAAA 2001:db8::1\n"
            + 'abs.example.test. 60 IN TXT "x"\n'
        )
        self.assertEqual(codes(result), set())
        owners = [(record.owner, record.rtype, record.ttl) for record in result.records]
        self.assertEqual(
            owners,
            [
                ("example.test.", "SOA", 3600),
                ("example.test.", "NS", 3600),
                ("ns1.example.test.", "A", 3600),
                ("ns1.example.test.", "AAAA", 3600),
                ("abs.example.test.", "TXT", 60),
            ],
        )

    def test_origin_directive_and_relative_change(self):
        result = parse(
            "$TTL 300\n"
            "$ORIGIN example.test.\n"
            "@ IN SOA ns1 hostmaster 1 3600 900 1209600 600\n"
            "$ORIGIN sub\n"
            "www IN A 192.0.2.1\n"
        )
        self.assertEqual(result.origin, "example.test.")
        self.assertEqual(result.records[1].owner, "www.sub.example.test.")
        self.assertEqual(result.records[1].ttl, 300)

    def test_ttl_units_and_fallback_to_last_explicit(self):
        result = parse("$ORIGIN example.test.\na 1h IN A 192.0.2.1\nb IN A 192.0.2.2\n")
        self.assertEqual([record.ttl for record in result.records], [3600, 3600])

    def test_missing_ttl(self):
        result = parse("$ORIGIN example.test.\nwww IN A 192.0.2.1\n")
        self.assertEqual([f.code for f in result.findings], ["missing-ttl"])
        self.assertEqual(result.records, [])

    def test_invalid_ttl_values(self):
        for value in ("1x", "99999999999999", "abc"):
            with self.subTest(value=value):
                result = parse("$TTL {}\nwww IN A 192.0.2.1\n".format(value))
                self.assertIn("invalid-ttl", codes(result))

    def test_invalid_ttl_on_record(self):
        result = parse("$TTL 60\nwww 99999999999999 IN A 192.0.2.1\n")
        self.assertIn("invalid-ttl", codes(result))
        self.assertEqual(result.findings[0].owner, "www.example.test.")

    def test_ttl_suffix_combinations(self):
        result = parse("$TTL 3600\nwww 1w2d3h4m5s IN A 192.0.2.1\n")
        self.assertEqual(result.records[0].ttl, 788645)
        result = parse("$TTL 3600\nwww 1h30m IN A 192.0.2.1\n")
        self.assertEqual(result.records[0].ttl, 5400)

    def test_class_optional_in_and_unsupported(self):
        result = parse("$ORIGIN example.test.\n$TTL 60\nwww 60 A 192.0.2.1\n")
        self.assertEqual(codes(result), set())
        self.assertEqual(result.records[0].rrclass, "IN")
        for cls in ("CH", "HS", "CS"):
            with self.subTest(cls=cls):
                result = parse("$ORIGIN example.test.\n$TTL 60\nwww {} A 192.0.2.1\n".format(cls))
                self.assertIn("invalid-class", codes(result))

    def test_quirky_but_valid_token_order(self):
        result = parse("$ORIGIN example.test.\n$TTL 60\nwww IN 120 A 192.0.2.1\n")
        self.assertEqual(result.records[0].ttl, 120)

    def test_class_ttl_order(self):
        result = parse("$ORIGIN example.test.\n$TTL 60\nwww IN 120 IN A 192.0.2.1\n")
        # Two class tokens: the second is not a valid type token.
        self.assertIn("syntax-error", codes(result))


class StructuralErrorTests(unittest.TestCase):
    def test_missing_owner(self):
        result = parse("$ORIGIN example.test.\n$TTL 60\n  IN A 192.0.2.1\n")
        self.assertEqual([f.code for f in result.findings], ["missing-owner"])

    def test_missing_origin_for_relative_name(self):
        result = ZoneParser().parse_text("$TTL 60\nwww IN A 192.0.2.1\n", file="x.zone")
        self.assertEqual([f.code for f in result.findings], ["missing-origin"])
        result = ZoneParser().parse_text("$TTL 60\n@ IN A 192.0.2.1\n", file="x.zone")
        self.assertEqual([f.code for f in result.findings], ["missing-origin"])

    def test_absolute_owner_without_origin_is_allowed(self):
        result = ZoneParser().parse_text("$TTL 60\nwww.example.test. IN A 192.0.2.1\n", file="x")
        self.assertEqual(codes(result), set())
        self.assertIsNone(result.origin)

    def test_invalid_owner_names(self):
        cases = ("bad..name IN A 192.0.2.1", "*x.example.test. IN A 192.0.2.1")
        for line in cases:
            with self.subTest(line=line):
                result = parse("$ORIGIN example.test.\n$TTL 60\n" + line + "\n")
                self.assertIn("invalid-name", codes(result))

    def test_unknown_directive(self):
        result = parse("$ORIGIN example.test.\n$GENERATE 1-2 host$ A 192.0.2.$\n")
        self.assertIn("unknown-directive", codes(result))
        self.assertIn("$GENERATE", result.findings[0].message)

    def test_syntax_errors(self):
        cases = (
            "$ORIGIN example.test.\n$TTL 60\nwww\n",
            "$ORIGIN example.test.\n$TTL 60\nwww IN _bad 192.0.2.1\n",
            "$ORIGIN\n",
            "$TTL\n",
            "$TTL 60 extra\n",
            "$ORIGIN example.test.\n$TTL 60\nwww IN A 192.0.2.1)\n",
            '$ORIGIN example.test.\n$TTL 60\nwww IN TXT "unterminated\n',
            '$ORIGIN example.test.\n$TTL 60\nwww IN TXT ( "open"\n',
        )
        for text in cases:
            with self.subTest(text=text):
                result = parse(text)
                self.assertIn("syntax-error", codes(result))

    def test_multiline_parens_and_blank_lines(self):
        result = parse(
            '$ORIGIN example.test.\nwww 60 IN TXT (\n  "one"\n\n  ; a comment inside\n  "two"\n)\n'
        )
        self.assertEqual(result.records[0].line, 2)
        self.assertEqual(result.records[0].data["strings"], ["one", "two"])

    def test_owner_quoted_rejected(self):
        result = parse('$ORIGIN example.test.\n$TTL 60\n"www" IN A 192.0.2.1\n')
        self.assertIn("invalid-name", codes(result))

    def test_line_numbers_and_file(self):
        result = parse(HEADER + SOA + NS + "bad..name IN A 192.0.2.1\n")
        finding = [f for f in result.findings if f.code == "invalid-name"][0]
        self.assertEqual(finding.file, "test.zone")
        self.assertEqual(finding.line, 6)
        self.assertEqual(finding.location(), "test.zone:6")

    def test_unknown_rr_type_is_warning_and_kept(self):
        result = parse('$ORIGIN example.test.\n$TTL 60\nwww IN NAPTR 100 10 "u" "E2U+sip" "" x\n')
        self.assertEqual([f.code for f in result.findings], ["unknown-rr-type"])
        self.assertEqual(result.findings[0].severity, "warning")
        self.assertEqual(result.records[0].rtype, "NAPTR")
        self.assertEqual(result.records[0].rdata, '100 10 "u" "E2U+sip" "" x')

    def test_invalid_rdata_record_is_not_kept(self):
        result = parse("$ORIGIN example.test.\n$TTL 60\nwww IN A not-an-ip\n")
        self.assertEqual([f.code for f in result.findings], ["invalid-rdata"])
        self.assertEqual(result.records, [])

    def test_quoted_escapes_in_txt(self):
        result = parse('$ORIGIN example.test.\n$TTL 60\nwww IN TXT "a\\\\b\\"c\\065"\n')
        self.assertEqual(result.records[0].data["strings"], ['a\\b"cA'])
        self.assertEqual(result.records[0].rdata, '"a\\\\b\\"cA"')

    def test_parse_file_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ZonelintError):
                ZoneParser().parse_file(os.path.join(tmp, "missing.zone"))
            with self.assertRaises(ZonelintError):
                ZoneParser(origin="bad..origin").parse_file(os.path.join(tmp, "missing.zone"))

    def test_parse_file_origin_argument_bare_and_absolute(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "zone"
            path.write_text(SOA + NS, encoding="utf-8")
            result = ZoneParser(origin="example.test").parse_file(str(path))
            self.assertEqual(result.origin, "example.test.")
            result = ZoneParser(origin="example.test.").parse_file(str(path))
            self.assertEqual(result.origin, "example.test.")


class IncludeTests(unittest.TestCase):
    def test_include_relative_path_and_origin_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "sub").mkdir()
            (base / "sub" / "part.zone").write_text("www IN A 192.0.2.1\n", encoding="utf-8")
            main = base / "main.zone"
            main.write_text(
                "$ORIGIN example.test.\n$TTL 3600\n$INCLUDE sub/part.zone\nmail IN A 192.0.2.2\n",
                encoding="utf-8",
            )
            result = ZoneParser().parse_file(str(main))
            self.assertEqual(codes(result), set())
            self.assertEqual(result.records[0].owner, "www.example.test.")
            self.assertEqual(result.records[0].ttl, 3600)
            self.assertEqual(result.records[1].owner, "mail.example.test.")
            self.assertTrue(result.records[0].file.endswith("sub/part.zone"))

    def test_include_with_explicit_origin_and_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "part.zone").write_text("www 60 IN A 192.0.2.1\n", encoding="utf-8")
            main = base / "main.zone"
            main.write_text(
                "$ORIGIN example.test.\n"
                "$TTL 3600\n"
                "$INCLUDE part.zone sub\n"
                "mail 60 IN A 192.0.2.2\n",
                encoding="utf-8",
            )
            result = ZoneParser().parse_file(str(main))
            self.assertEqual(result.records[0].owner, "www.sub.example.test.")
            self.assertEqual(result.records[1].owner, "mail.example.test.")

    def test_include_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp) / "main.zone"
            main.write_text("$INCLUDE missing.zone\n", encoding="utf-8")
            result = ZoneParser().parse_file(str(main))
            self.assertIn("include-error", codes(result))
            self.assertEqual(result.findings[0].line, 1)

    def test_include_cycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "a.zone").write_text("$INCLUDE b.zone\n", encoding="utf-8")
            (base / "b.zone").write_text("$INCLUDE a.zone\n", encoding="utf-8")
            result = ZoneParser().parse_file(str(base / "a.zone"))
            self.assertIn("include-error", codes(result))
            self.assertTrue(any("cycle" in f.message for f in result.findings))

    def test_include_self_cycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.zone"
            path.write_text("$INCLUDE a.zone\n", encoding="utf-8")
            result = ZoneParser().parse_file(str(path))
            self.assertTrue(any("cycle" in f.message for f in result.findings))

    def test_include_depth_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for index in range(12):
                name = "z{}.zone".format(index)
                if index < 11:
                    (base / name).write_text(
                        "$INCLUDE z{}.zone\n".format(index + 1), encoding="utf-8"
                    )
                else:
                    (base / name).write_text("$ORIGIN example.test.\n$TTL 60\n", encoding="utf-8")
            result = ZoneParser().parse_file(str(base / "z0.zone"))
            self.assertIn("include-error", codes(result))
            self.assertTrue(any("depth" in f.message for f in result.findings))

    def test_include_invalid_origin_argument(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "part.zone").write_text("", encoding="utf-8")
            main = base / "main.zone"
            main.write_text("$INCLUDE part.zone bad..origin\n", encoding="utf-8")
            result = ZoneParser().parse_file(str(main))
            self.assertIn("invalid-origin", codes(result))

    def test_include_bad_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            main = Path(tmp) / "main.zone"
            main.write_text("$INCLUDE\n", encoding="utf-8")
            result = ZoneParser().parse_file(str(main))
            self.assertIn("syntax-error", codes(result))


if __name__ == "__main__":
    unittest.main()
