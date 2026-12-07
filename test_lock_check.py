#!/usr/bin/env python3
"""Offline unit tests for LOCK CHECK v0.2 verdict logic, platform detection, and owner lines."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import lock_check as lc


def make_cert(
    *,
    source: str = "served",
    index: int = 0,
    subject: str = "CN=example.com",
    issuer: str = "CN=Example CA",
    is_ca: bool | None = False,
    key_type: str = "ECDSA",
    key_bits: int | None = 256,
    ec_curve: str | None = "P-256",
    ec_oid: str | None = "prime256v1",
    parse_ok: bool = True,
    parse_error: str | None = None,
) -> lc.CertInfo:
    is_p256 = key_type == "ECDSA" and (
        (ec_curve or "").upper() == "P-256"
        or (ec_oid or "").lower() in {"prime256v1", "secp256r1"}
    )
    return lc.CertInfo(
        source=source,
        index=index,
        subject=subject,
        issuer=issuer,
        text_subject=subject,
        text_issuer=issuer,
        sha256="AA:BB:CC",
        not_before="Jan 1 00:00:00 2026 GMT",
        not_after="Jan 1 00:00:00 2028 GMT",
        is_ca=is_ca,
        key_type=key_type,
        key_bits=key_bits,
        ec_curve=ec_curve,
        ec_oid=ec_oid,
        is_p256=is_p256,
        is_p256_ca=bool(is_ca is True and is_p256),
        parse_ok=parse_ok,
        parse_error=parse_error,
    )


class LockCheckTests(unittest.TestCase):
    def test_p256_leaf_with_p384_cas_and_rsa_root_is_not_affected(self) -> None:
        served = [
            make_cert(index=0, subject="CN=*.wikipedia.org", issuer="CN=YE2", is_ca=False),
            make_cert(
                index=1,
                subject="CN=YE2",
                issuer="CN=Root YE",
                is_ca=True,
                key_bits=384,
                ec_curve="P-384",
                ec_oid="secp384r1",
            ),
            make_cert(
                index=2,
                subject="CN=ISRG Root X2",
                issuer="CN=ISRG Root X1",
                is_ca=True,
                key_bits=384,
                ec_curve="P-384",
                ec_oid="secp384r1",
            ),
        ]
        anchors = [
            make_cert(
                source="trust_store",
                index=3,
                subject="CN=ISRG Root X1",
                issuer="CN=ISRG Root X1",
                is_ca=True,
                key_type="RSA",
                key_bits=4096,
                ec_curve=None,
                ec_oid=None,
            )
        ]
        res = lc.evaluate_chrome_p256_ca(
            served, anchors, connect_ok=True, verify_ok=True, verify_msg="0 (ok)"
        )
        self.assertEqual(res.verdict, "not affected")
        self.assertIsNone(res.fix_line)
        self.assertIsNotNone(res.deciding_cert)
        self.assertEqual(res.deciding_cert["subject"], "CN=YE2")

    def test_p256_leaf_and_p256_ca_decides_on_ca_not_leaf(self) -> None:
        served = [
            make_cert(index=0, subject="CN=*.google.com", issuer="CN=WE2", is_ca=False),
            make_cert(index=1, subject="CN=WE2", issuer="CN=GTS Root R4", is_ca=True),
            make_cert(
                index=2,
                subject="CN=GTS Root R4",
                issuer="CN=GlobalSign Root CA",
                is_ca=True,
                key_bits=384,
                ec_curve="P-384",
                ec_oid="secp384r1",
            ),
        ]
        res = lc.evaluate_chrome_p256_ca(
            served, [], connect_ok=True, verify_ok=True, verify_msg="0 (ok)"
        )
        self.assertEqual(res.verdict, "affected")
        self.assertIsNotNone(res.deciding_cert)
        self.assertEqual(res.deciding_cert["subject"], "CN=WE2")
        self.assertTrue(res.deciding_cert["is_ca"])
        self.assertEqual(res.fix_line, lc.GOOGLE_FIX_LINE)

    def test_omitted_p256_trust_store_root_is_affected(self) -> None:
        served = [
            make_cert(
                index=0,
                subject="CN=site.test",
                issuer="CN=Inter P384",
                is_ca=False,
                key_type="RSA",
                key_bits=2048,
                ec_curve=None,
                ec_oid=None,
            ),
            make_cert(
                index=1,
                subject="CN=Inter P384",
                issuer="CN=Root P256",
                is_ca=True,
                key_bits=384,
                ec_curve="P-384",
                ec_oid="secp384r1",
            ),
        ]
        anchors = [
            make_cert(
                source="trust_store",
                index=2,
                subject="CN=Root P256",
                issuer="CN=Root P256",
                is_ca=True,
                key_type="ECDSA",
                key_bits=256,
                ec_curve="P-256",
                ec_oid="prime256v1",
            )
        ]
        res = lc.evaluate_chrome_p256_ca(
            served, anchors, connect_ok=True, verify_ok=True, verify_msg="0 (ok)"
        )
        self.assertEqual(res.verdict, "affected")
        self.assertEqual(res.deciding_cert["subject"], "CN=Root P256")
        self.assertEqual(res.deciding_cert["source"], "trust_store")
        self.assertEqual(res.fix_line, lc.GOOGLE_FIX_LINE)

    def test_unverified_chain_is_unresolved_never_not_affected(self) -> None:
        served = [
            make_cert(index=0, subject="CN=broken.test", issuer="CN=Missing CA", is_ca=False),
        ]
        res = lc.evaluate_chrome_p256_ca(
            served,
            [],
            connect_ok=True,
            verify_ok=False,
            verify_msg="20 (unable to get local issuer certificate)",
        )
        self.assertEqual(res.verdict, "unresolved")
        self.assertIsNone(res.fix_line)

    def test_missing_trust_anchor_is_unresolved_never_not_affected(self) -> None:
        served = [
            make_cert(index=0, subject="CN=site.test", issuer="CN=Inter", is_ca=False),
            make_cert(
                index=1,
                subject="CN=Inter",
                issuer="CN=Unknown Root",
                is_ca=True,
                key_bits=384,
                ec_curve="P-384",
                ec_oid="secp384r1",
            ),
        ]
        res = lc.evaluate_chrome_p256_ca(
            served, [], connect_ok=True, verify_ok=True, verify_msg="0 (ok)"
        )
        self.assertEqual(res.verdict, "unresolved")
        self.assertIsNone(res.fix_line)

    def test_unparseable_served_cert_is_unresolved(self) -> None:
        served = [
            make_cert(index=0, subject="CN=site.test", issuer="CN=Inter", is_ca=False),
            make_cert(
                index=1,
                subject="CN=Inter",
                issuer="CN=Root",
                is_ca=True,
                ec_curve=None,
                ec_oid=None,
                parse_ok=False,
                parse_error="ECDSA curve missing",
            ),
        ]
        res = lc.evaluate_chrome_p256_ca(
            served, [], connect_ok=True, verify_ok=True, verify_msg="0 (ok)"
        )
        self.assertEqual(res.verdict, "unresolved")
        self.assertIsNone(res.fix_line)

    def test_self_signed_non_p256_root_in_served_bundle_needs_no_store_lookup(self) -> None:
        served = [
            make_cert(index=0, subject="CN=site.test", issuer="CN=Self Root", is_ca=False),
            make_cert(
                index=1,
                subject="CN=Self Root",
                issuer="CN=Self Root",
                is_ca=True,
                key_type="RSA",
                key_bits=4096,
                ec_curve=None,
                ec_oid=None,
            ),
        ]
        res = lc.evaluate_chrome_p256_ca(
            served, [], connect_ok=True, verify_ok=True, verify_msg="0 (ok)"
        )
        self.assertEqual(res.verdict, "not affected")
        self.assertIsNone(res.fix_line)

    def test_parse_cert_text_fields_distinguishes_leaf_and_ca(self) -> None:
        sample_ca = """Certificate:
    Data:
        Issuer: C=US, O=Google Trust Services LLC, CN=GTS Root R4
        Validity
            Not Before: Dec 13 09:00:00 2023 GMT
            Not After : Feb 20 14:00:00 2029 GMT
        Subject: C=US, O=Google Trust Services, CN=WE2
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                ASN1 OID: prime256v1
                NIST CURVE: P-256
        X509v3 extensions:
            X509v3 Basic Constraints: critical
                CA:TRUE, pathlen:0
"""
        info = lc.parse_cert_text_fields(sample_ca, source="served", index=1)
        self.assertTrue(info.parse_ok)
        self.assertTrue(info.is_ca)
        self.assertTrue(info.is_p256)
        self.assertTrue(info.is_p256_ca)

        sample_leaf = sample_ca.replace("CA:TRUE, pathlen:0", "CA:FALSE")
        leaf = lc.parse_cert_text_fields(sample_leaf, source="served", index=0)
        self.assertTrue(leaf.parse_ok)
        self.assertFalse(leaf.is_ca)
        self.assertTrue(leaf.is_p256)
        self.assertFalse(leaf.is_p256_ca)

    def test_refuses_libressl_if_present(self) -> None:
        if Path("/usr/bin/openssl").is_file():
            with self.assertRaises(RuntimeError):
                lc.verify_openssl_binary("/usr/bin/openssl")

    def test_normalize_target(self) -> None:
        self.assertEqual(lc.normalize_target("google.com"), ("google.com", 443))
        self.assertEqual(lc.normalize_target("https://wikipedia.org/wiki/Main_Page"), ("wikipedia.org", 443))
        self.assertEqual(lc.normalize_target("example.com:8443"), ("example.com", 8443))

    def test_load_targets_file_strips_comments_blanks_and_dupes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sites.txt"
            p.write_text(
                "# header comment\n\ngoogle.com\nwikipedia.org # inline note\nGOOGLE.COM\n  github.com  \n",
                encoding="utf-8",
            )
            self.assertEqual(
                lc.load_targets_file(p),
                ["google.com", "wikipedia.org", "github.com"],
            )

    def test_build_run_summary_counts_elapsed_and_unresolved(self) -> None:
        fake_results = [
            {
                "host": "google.com",
                "port": 443,
                "checked_at_utc": "2026-12-06T17:00:00Z",
                "elapsed_ms": 310.2,
                "column1_chrome_2027_03_15": {
                    "verdict": "affected",
                    "deciding_cert": {"subject": "CN=WE2", "key": "ECDSA P-256 (prime256v1)"},
                },
                "column2_pq_tls13_x25519mlkem768": {"verdict": "yes", "negotiated_group": "X25519MLKEM768"},
                "raw_chain_file": "/tmp/g.pem",
                "receipt_file": "/tmp/g.json",
            },
            {
                "host": "wikipedia.org",
                "port": 443,
                "checked_at_utc": "2026-12-06T17:00:01Z",
                "elapsed_ms": 280.4,
                "column1_chrome_2027_03_15": {
                    "verdict": "not affected",
                    "deciding_cert": {"subject": "CN=YE2", "key": "ECDSA P-384 (secp384r1)"},
                },
                "column2_pq_tls13_x25519mlkem768": {"verdict": "no", "negotiated_group": "X25519"},
                "raw_chain_file": "/tmp/w.pem",
                "receipt_file": "/tmp/w.json",
            },
            {
                "host": "bad.invalid",
                "port": 443,
                "checked_at_utc": "2026-12-06T17:00:02Z",
                "elapsed_ms": 50.0,
                "column1_chrome_2027_03_15": {"verdict": "unresolved", "deciding_cert": None},
                "column2_pq_tls13_x25519mlkem768": {"verdict": "unknown", "negotiated_group": None},
                "raw_chain_file": "/tmp/b.pem",
                "receipt_file": "/tmp/b.json",
            },
        ]
        summary = lc.build_run_summary(
            fake_results,
            elapsed_seconds=1.23456,
            run_at_utc="2026-12-06T17:00:00Z",
            summary_file="/tmp/run_summary.json",
        )
        self.assertEqual(summary["sites_checked"], 3)
        self.assertEqual(summary["elapsed_seconds"], 1.235)
        self.assertEqual(summary["unresolved_count"], 1)
        self.assertEqual(summary["unresolved_hosts"], ["bad.invalid"])
        self.assertEqual(summary["column1_counts"], {"affected": 1, "not affected": 1, "unresolved": 1})
        self.assertEqual(summary["column2_counts"], {"yes": 1, "no": 1, "unknown": 1})
        self.assertEqual(summary["llm_calls"], 0)
        text = lc.format_run_summary(summary)
        self.assertIn("Sites checked: 3", text)
        self.assertIn("Unresolved: 1", text)

    def test_pq_probe_failed_handshake_null_group_tls12_baseline_not_null(self) -> None:
        # Exact OpenSSL 3.6.3 output shape from mastercard.com / treasury.gov (TLSv1.2-only)
        failed_out = (
            "CONNECTED(00000005)\n"
            "---\n"
            "Negotiated TLS1.3 group: <NULL>\n"
            "New, (NONE), Cipher is (NONE)\n"
            "Protocol: TLSv1.3\n"
        )
        failed_err = (
            "00A1F55CF87F0000:error:0A000410:SSL routines:ssl3_read_bytes:"
            "ssl/tls alert handshake failure:ssl/record/rec_layer_s3.c:918:SSL alert number 40\n"
        )
        fake_proc = subprocess.CompletedProcess(
            args=["openssl"], returncode=1, stdout=failed_out, stderr=failed_err
        )
        with mock.patch("lock_check.subprocess.run", return_value=fake_proc):
            res = lc.probe_pq_kex(
                "treasury.gov", 443, "/usr/local/opt/openssl@3/bin/openssl", 10, baseline_protocol="TLSv1.2"
            )
        self.assertEqual(res.verdict, "no")
        self.assertEqual(res.protocol, "TLSv1.2")
        self.assertIsNone(res.negotiated_group)
        self.assertIn("TLSv1.2", res.detail)

    def test_pq_probe_failed_handshake_null_group_tls13_baseline_is_unknown(self) -> None:
        failed_out = (
            "CONNECTED(00000005)\n"
            "---\n"
            "Negotiated TLS1.3 group: <NULL>\n"
            "New, (NONE), Cipher is (NONE)\n"
            "Protocol: TLSv1.3\n"
        )
        fake_proc = subprocess.CompletedProcess(
            args=["openssl"], returncode=1, stdout=failed_out, stderr="SSL alert number 40\n"
        )
        with mock.patch("lock_check.subprocess.run", return_value=fake_proc):
            res = lc.probe_pq_kex(
                "middlebox.test", 443, "/usr/local/opt/openssl@3/bin/openssl", 10, baseline_protocol="TLSv1.3"
            )
        self.assertEqual(res.verdict, "unknown")
        self.assertIsNone(res.negotiated_group)

    def test_classify_domain_type_distinguishes_custom_vs_platform_subdomain(self) -> None:
        self.assertEqual(lc.classify_domain_type("www.izzywheels.com"), "custom_domain")
        self.assertEqual(lc.classify_domain_type("runmitts.com"), "custom_domain")
        self.assertEqual(lc.classify_domain_type("wixsite.com"), "custom_domain")
        self.assertEqual(lc.classify_domain_type("demo.wixsite.com"), "platform_subdomain")
        self.assertEqual(lc.classify_domain_type("shop.myshopify.com"), "platform_subdomain")
        self.assertEqual(lc.classify_domain_type("sweetsandmeatsbbq.godaddysites.com"), "platform_subdomain")
        self.assertEqual(lc.classify_domain_type("en.blog.wordpress.com"), "platform_subdomain")
        self.assertEqual(lc.classify_domain_type("demo.webflow.io"), "platform_subdomain")
        self.assertEqual(lc.classify_domain_type("pessosices.square.site"), "platform_subdomain")
        self.assertEqual(lc.classify_domain_type("sites.google.com"), "platform_subdomain")
        self.assertEqual(lc.classify_domain_type("kikoplastic.weebly.com"), "platform_subdomain")

    def test_detect_platform_all_ten_platforms_from_headers_and_cnames(self) -> None:
        cases = [
            (
                "www.izzywheels.com",
                ["cdn3.wixdns.net"],
                {"server": ["cloudflare"], "x-wix-request-id": ["1796661233.1"]},
                "Wix",
            ),
            (
                "www.supernaturalkitchen.com",
                ["ext-sq.squarespace.com"],
                {"server": ["Squarespace"]},
                "Squarespace",
            ),
            (
                "www.eurosportscamps.com",
                ["990be550.translate-cf.weglot.io"],
                {"server": ["cloudflare"], "x-contextid": ["V4BkYTCj/DwCq9NHh"], "set-cookie": ["crumb=abc; Path=/"]},
                "Squarespace",
            ),
            (
                "www.houseplant.com",
                ["shops.myshopify.com"],
                {"server": ["cloudflare"], "powered-by": ["Shopify"], "set-cookie": ["_shopify_s=1"]},
                "Shopify",
            ),
            (
                "runmitts.com",
                [],
                {
                    "server": ["DPS/2.0.0+sha-56a9698"],
                    "set-cookie": ["dps_site_id=us-east-1; path=/; secure"],
                    "content-security-policy": ["frame-ancestors 'self' godaddy.com *.godaddy.com"],
                },
                "GoDaddy Website Builder",
            ),
            (
                "automattic.com",
                [],
                {"server": ["nginx"], "host-header": ["WordPress.com"], "server-timing": ["a8c-cdn, dc;desc=jfk"]},
                "WordPress.com",
            ),
            (
                "www.jasper.ai",
                ["cdn.webflow.com"],
                {"server": ["cloudflare"], "x-wf-region": ["us-east-1"]},
                "Webflow",
            ),
            (
                "pessosices.square.site",
                [],
                {"server": ["cloudflare"], "x-host": ["blu84.sf2p.intern.weebly.net"]},
                "Square Online",
            ),
            (
                "kikoplastic.weebly.com",
                [],
                {"server": ["cloudflare"], "x-host": ["blu21.sf2p.intern.weebly.net"]},
                "Weebly",
            ),
            (
                "www.pessosices.com",
                [],
                {"server": ["cloudflare"], "x-host": ["grn40.sf2p.intern.weebly.net"]},
                "Square Online / Weebly",
            ),
            (
                "www.jivrus.com",
                ["ghs.googlehosted.com"],
                {
                    "server": ["ESF"],
                    "reporting-endpoints": ['default="/web-reports?bl=editors.sites-viewer-frontend_20261202.00_p1"'],
                },
                "Google Sites",
            ),
            (
                "sites.google.com",
                [],
                {"server": ["GSE"]},
                "Google Sites",
            ),
            (
                "www.innovativ-hoisting.com",
                ["s.multiscreensite.com"],
                {"server": ["nginx"], "d-cache": ["from-cache"], "d-geo": ["US"]},
                "Duda",
            ),
        ]
        for host, cnames, headers, expected in cases:
            with self.subTest(host=host, expected=expected):
                plat, ev = lc.detect_platform_from_signals(host, cnames, headers)
                self.assertEqual(plat, expected)
                self.assertTrue(ev, f"Expected non-empty evidence for {host}")

    def test_detect_platform_unknown_never_guesses(self) -> None:
        unknown_cases = [
            # Generic CDN / server headers only
            ("example.com", [], {"server": ["cloudflare"]}),
            ("example.org", [], {"server": ["nginx"], "x-powered-by": ["PHP/8.3.37"]}),
            # Empty signals even on a platform subdomain hostname -> must not guess without live evidence
            ("ghost.weebly.com", [], {}),
            ("ghost.wixsite.com", [], {}),
            # Google Hosted CNAME without Google Sites viewer header -> could be App Engine/Workspace
            ("app.example.com", ["ghs.googlehosted.com"], {"server": ["ESF"]}),
            # Generic DPS header without GoDaddy cookie or CSP -> do not guess
            ("other.example.com", [], {"server": ["DPS/1.0"]}),
            # Ambiguous conflicting signals from two platforms -> refuse to guess
            (
                "migrating.example.com",
                ["cdn3.wixdns.net"],
                {"x-wix-request-id": ["123"], "powered-by": ["Shopify"]},
            ),
        ]
        for host, cnames, headers in unknown_cases:
            with self.subTest(host=host):
                plat, ev = lc.detect_platform_from_signals(host, cnames, headers)
                self.assertEqual(plat, "unknown")
                self.assertEqual(ev, [])

    def test_owner_line_all_verdicts_known_and_unknown_platform(self) -> None:
        aff_wix = lc.build_owner_line("affected", "Wix")
        self.assertEqual(
            aff_wix,
            "Your site runs on Wix. If nothing changes, Chrome will show visitors a full-page "
            "warning starting March 15, 2027. The fix is Wix's, not yours: ask them to move "
            "your certificate to a non-P-256 issuing CA.",
        )

        aff_unk = lc.build_owner_line("affected", "unknown")
        self.assertIn("March 15, 2027", aff_unk)
        self.assertIn("The fix is your host's, not yours: ask them to move your certificate to a non-P-256 issuing CA.", aff_unk)
        self.assertNotIn("Your site runs on unknown", aff_unk)

        self.assertEqual(lc.build_owner_line("not affected", "Shopify"), "Nothing to do.")
        self.assertEqual(lc.build_owner_line("not affected", "unknown"), "Nothing to do.")

        self.assertEqual(
            lc.build_owner_line("unresolved", "Squarespace"),
            "We couldn't read your full certificate chain. That is not a pass.",
        )
        self.assertEqual(
            lc.build_owner_line("unresolved", "unknown"),
            "We couldn't read your full certificate chain. That is not a pass.",
        )

    def test_format_plain_includes_platform_and_owner_line(self) -> None:
        record = {
            "host": "shop.example.com",
            "port": 443,
            "checked_at_utc": "2026-12-07T16:40:00Z",
            "platform": {
                "platform": "Shopify",
                "domain_type": "custom_domain",
                "evidence": ["cname: shops.myshopify.com", "header: powered-by=Shopify"],
                "cnames": ["shops.myshopify.com"],
                "http_status": 200,
                "probe_error": None,
            },
            "owner_line": lc.build_owner_line("affected", "Shopify"),
            "column1_chrome_2027_03_15": {
                "verdict": "affected",
                "reason": "Served CA certificate uses ECDSA P-256 (prime256v1)",
                "deciding_cert": {
                    "source": "served",
                    "subject": "CN=WE1",
                    "is_ca": True,
                    "key": "ECDSA P-256 (prime256v1)",
                },
                "fix_line": lc.GOOGLE_FIX_LINE,
            },
            "column2_pq_tls13_x25519mlkem768": {
                "verdict": "yes",
                "negotiated_group": "X25519MLKEM768",
                "detail": "Negotiated X25519MLKEM768 in TLSv1.3",
            },
            "raw_chain_file": "/tmp/shop_chain.pem",
            "served_chain": [],
        }
        out = lc.format_plain(record)
        self.assertIn("Platform: Shopify (custom_domain)", out)
        self.assertIn("Owner: Your site runs on Shopify.", out)
        self.assertIn("Fix: Website operators can check", out)


if __name__ == "__main__":
    unittest.main()
