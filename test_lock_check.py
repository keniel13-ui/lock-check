#!/usr/bin/env python3
"""Offline unit tests for LOCK CHECK v0 verdict logic and wrong-reason traps."""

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


if __name__ == "__main__":
    unittest.main()
