import datetime as dt
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import chrome_root_check as check


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required")
class ChromePathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin = shutil.which("openssl")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cwd = Path(cls.tmp.name)
        cls.now = dt.datetime.now(check.UTC).replace(microsecond=0) + dt.timedelta(seconds=1)

        def command(*args):
            proc = subprocess.run([cls.bin, *args], cwd=cwd, capture_output=True, text=True)
            if proc.returncode:
                raise RuntimeError(proc.stderr)

        def issue(label, curve, issuer=None, *, ca=True, days=None, future=False):
            openssl_name = label if ca else "fixture.invalid"
            constraints = "CA:TRUE" if ca else "CA:FALSE"
            usage = "keyCertSign,cRLSign" if ca else "digitalSignature"
            ext = f"basicConstraints=critical,{constraints}\nkeyUsage=critical,{usage}\n"
            if not ca:
                ext += "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:fixture.invalid\n"
            (cwd / f"{label}.ext").write_text(ext)
            command("req", "-new", "-newkey", "ec", "-pkeyopt", f"ec_paramgen_curve:{curve}", "-noenc", "-subj", f"/CN={openssl_name}",
                    "-keyout", f"{label}.key", "-out", f"{label}.csr")
            signing = (["-CA", f"{issuer}.pem", "-CAkey", f"{issuer}.key", "-CAcreateserial"]
                       if issuer else ["-signkey", f"{label}.key"])
            if future:
                (cwd / "index.txt").write_text("")
                (cwd / "serial").write_text("1000\n")
                (cwd / "ca.cnf").write_text(
                    "[ca]\ndefault_ca=issuer\n[issuer]\ndatabase=index.txt\n"
                    "serial=serial\nnew_certs_dir=.\ndefault_md=sha256\n"
                    "policy=subject\n[subject]\ncommonName=supplied\n")
                start = (cls.now + dt.timedelta(days=1)).strftime("%Y%m%d%H%M%SZ")
                end = (cls.now + dt.timedelta(days=40)).strftime("%Y%m%d%H%M%SZ")
                command("ca", "-batch", "-notext", "-config", "ca.cnf",
                        "-cert", f"{issuer}.pem", "-keyfile", f"{issuer}.key",
                        "-in", f"{label}.csr", "-startdate", start, "-enddate", end,
                        "-extfile", f"{label}.ext", "-out", f"{label}.pem")
            else:
                days = days if days is not None else (400 if ca else 40)
                command("x509", "-req", "-in", f"{label}.csr", *signing, "-days", str(days),
                        "-extfile", f"{label}.ext", "-out", f"{label}.pem")
            return (cwd / f"{label}.pem").read_text().strip()

        cls.root = issue("root384", "secp384r1")
        cls.root256 = issue("root256", "prime256v1")
        cls.mid = issue("mid256", "prime256v1", "root384")
        cls.affected_leaf = issue("affected_leaf", "secp384r1", "mid256", ca=False)
        cls.clean_leaf = issue("clean_leaf", "prime256v1", "root384", ca=False)
        cls.root256_leaf = issue("root256_leaf", "secp384r1", "root256", ca=False)
        cls.future_leaf = issue("future_leaf", "secp384r1", "root384", ca=False, future=True)
        cls.short_mid = issue("short_mid", "prime256v1", "root384", days=20)
        cls.short_ca_leaf = issue("short_ca_leaf", "secp384r1", "short_mid", ca=False)

    def check(self, *pems, roots=None, host="fixture.invalid"):
        anchors = {check.fingerprint(pem): (pem, False)
                   for pem in ([self.root] if roots is None else roots)}
        return check.evaluate(host, pems, anchors, self.bin, self.now)

    def test_1_exact_pin_and_metadata_selects_only_roots(self):
        result = self.check(self.clean_leaf)
        self.assertEqual(result["chromium_commit"], "68d93a7795a77d0052e8eeebbc86e2cd49c7a7e3")
        anchors = check.load_anchors()
        self.assertGreater(len(anchors), 1)
        root_id, mid_id = map(check.fingerprint, (self.root, self.mid))
        metadata = (f'trust_anchors {{\n sha256_hex: "{root_id}"\n}}\n'
                    f'additional_certs {{\n sha256_hex: "{mid_id}"\n tls_trust_anchor: true\n}}\n')
        self.assertEqual(set(check.select_anchors(metadata, self.root + "\n" + self.mid)), {root_id})
        with self.assertRaises(ValueError):
            check.select_anchors(metadata, self.mid)

    def test_2_affected_requires_verified_p256_authority(self):
        good = self.check(self.affected_leaf, self.mid)["chrome_164_2027_03_15"]
        self.assertEqual(good["verdict"], "affected", good)
        self.assertEqual(len(good["verified_path"]), 3)
        bad = self.check(self.affected_leaf, self.mid, host="other.invalid")["chrome_164_2027_03_15"]
        self.assertEqual(bad["verdict"], "unresolved", bad)

    def test_3_clean_verified_path_ignores_unrelated_served_ca(self):
        result = self.check(self.clean_leaf, self.mid)["chrome_164_2027_03_15"]
        self.assertEqual(result["verdict"], "not affected", result)
        self.assertEqual(len(result["verified_path"]), 2)

    def test_4_incomplete_and_unpinned_even_if_separately_trusted(self):
        incomplete = self.check(self.affected_leaf)["chrome_164_2027_03_15"]
        self.assertEqual(incomplete["verdict"], "unresolved", incomplete)
        trusted = self.check(self.root256_leaf, roots=[self.root256])["chrome_164_2027_03_15"]
        self.assertEqual(trusted["verdict"], "affected", trusted)
        outside = self.check(self.root256_leaf, self.root256)["chrome_164_2027_03_15"]
        self.assertEqual(outside["verdict"], "unresolved", outside)
        self.assertTrue(outside["served_certificates"][1]["is_p256"])

    def test_5_leaf_only_is_never_a_finding(self):
        result = self.check(self.clean_leaf)["chrome_164_2027_03_15"]
        self.assertEqual(result["verdict"], "not affected", result)
        self.assertTrue(result["verified_path"][0]["is_p256"])

    def test_6_omitted_root_is_checked_and_reported(self):
        result = self.check(self.root256_leaf, roots=[self.root256])["chrome_164_2027_03_15"]
        self.assertEqual(result["verdict"], "affected", result)
        self.assertEqual(result["verified_path"][-1]["source"], "pinned_chrome_root")

    def test_7_expiry_is_separate_utc_and_strictly_under_30_days(self):
        result = self.check(self.clean_leaf)
        date = result["leaf_expiry"]
        end = dt.datetime.fromisoformat(date["end_utc"].replace("Z", "+00:00"))
        self.assertEqual(date["seconds_remaining"], int((end - self.now).total_seconds()))
        self.assertFalse(date["under_30_days"])
        cert = result["chrome_164_2027_03_15"]["served_certificates"][0]
        exactly = end - dt.timedelta(days=30)
        self.assertFalse(check.expiry(cert, exactly)["under_30_days"])
        self.assertTrue(check.expiry(cert, exactly + dt.timedelta(seconds=1))["under_30_days"])

    def test_8_no_score_or_binary_assurance_language(self):
        serialized = json.dumps(self.check(self.clean_leaf))
        self.assertFalse(re.search(r"\b(safe|unsafe|score)\b", serialized, re.I))

    def test_disallowed_target_never_runs_a_command(self):
        with patch.object(check, "run") as run:
            with self.assertRaises(ValueError):
                check.inspect("other.invalid", {}, self.bin, 1)
            run.assert_not_called()

    def test_chrome_specific_constraints_not_assumed_satisfied(self):
        anchors = {check.fingerprint(self.root): (self.root, True)}
        result = check.evaluate("fixture.invalid", [self.clean_leaf], anchors, self.bin, self.now)
        chrome = result["chrome_164_2027_03_15"]
        self.assertEqual(chrome["verdict"], "unresolved")
        self.assertIn("constraints", chrome["reason"])

    def expired_clock(self, leaf):
        cert = check.cert_evidence(self.bin, leaf, "served", 0)
        end = check.expiry(cert, self.now)["end_utc"]
        return dt.datetime.fromisoformat(end.replace("Z", "+00:00")) + dt.timedelta(days=1)

    def test_c7_expired_leaf_preserves_affected_intermediate_and_path(self):
        anchors = {check.fingerprint(self.root): (self.root, False)}
        before = self.check(self.affected_leaf, self.mid)["chrome_164_2027_03_15"]
        result = check.evaluate("fixture.invalid", [self.affected_leaf, self.mid], anchors,
                                self.bin, self.expired_clock(self.affected_leaf))
        after = result["chrome_164_2027_03_15"]
        self.assertEqual(before["verdict"], "affected")
        self.assertEqual(after["verdict"], "affected", after)
        self.assertEqual([c["sha256"] for c in before["verified_path"]],
                         [c["sha256"] for c in after["verified_path"]])
        self.assertTrue(after["verified_path"][1]["is_ca"])
        self.assertTrue(after["verified_path"][1]["is_p256"])
        self.assertEqual(result["leaf_expiry"]["seconds_remaining"], -86400)
        self.assertIn("certificate has expired", after.get("connection_error", ""))

    def test_c7_expired_leaf_preserves_affected_omitted_root(self):
        anchors = {check.fingerprint(self.root256): (self.root256, False)}
        result = check.evaluate("fixture.invalid", [self.root256_leaf], anchors,
                                self.bin, self.expired_clock(self.root256_leaf))
        chrome = result["chrome_164_2027_03_15"]
        self.assertEqual(chrome["verdict"], "affected", chrome)
        self.assertEqual(chrome["verified_path"][-1]["sha256"], check.fingerprint(self.root256))
        self.assertEqual(chrome["verified_path"][-1]["source"], "pinned_chrome_root")
        self.assertEqual(result["leaf_expiry"]["seconds_remaining"], -86400)

    def test_e1_clean_expired_leaf_stays_unresolved(self):
        anchors = {check.fingerprint(self.root): (self.root, False)}
        self.assertEqual(self.check(self.clean_leaf)["chrome_164_2027_03_15"]["verdict"], "not affected")
        result = check.evaluate("fixture.invalid", [self.clean_leaf], anchors,
                                self.bin, self.expired_clock(self.clean_leaf))
        chrome = result["chrome_164_2027_03_15"]
        self.assertEqual(chrome["verdict"], "unresolved", chrome)
        self.assertIn("certificate has expired", chrome["reason"])
        self.assertEqual(result["leaf_expiry"]["seconds_remaining"], -86400)

    def test_e1_clean_future_leaf_stays_unresolved_for_leaf_time(self):
        result = self.check(self.future_leaf)
        chrome = result["chrome_164_2027_03_15"]
        self.assertEqual(chrome["verdict"], "unresolved", chrome)
        self.assertIn("error 9 at 0 depth lookup: certificate is not yet valid", chrome["reason"])
        self.assertGreater(result["leaf_expiry"]["seconds_remaining"], 0)

    def test_e1_clean_missing_leaf_dates_stays_unresolved(self):
        original = check.cert_evidence
        def without_leaf_dates(openssl, pem, source, i):
            cert = original(openssl, pem, source, i)
            if i == 0:
                cert["not_before"] = cert["not_after"] = ""
            return cert
        # Evidence-reader failure, not a forged unsigned certificate: OpenSSL
        # can verify this control, but the report lacks readable leaf dates.
        with patch.object(check, "cert_evidence", side_effect=without_leaf_dates):
            result = self.check(self.clean_leaf)
        chrome = result["chrome_164_2027_03_15"]
        self.assertEqual(chrome["verdict"], "unresolved", chrome)
        self.assertIn("Leaf validity dates are missing or unreadable", chrome["reason"])
        self.assertIsNone(result["leaf_expiry"]["end_utc"])

    def test_c7_does_not_bypass_other_verification_failures(self):
        anchors = {check.fingerprint(self.root): (self.root, False)}
        # Flip a signature byte, retaining the leaf's identity, key and dates.
        der = bytearray(check.base64.b64decode("".join(self.affected_leaf.splitlines()[1:-1])))
        der[-1] ^= 1
        encoded = check.base64.b64encode(der).decode("ascii")
        corrupt = "-----BEGIN CERTIFICATE-----\n" + "\n".join(
            encoded[i:i + 64] for i in range(0, len(encoded), 64)) + "\n-----END CERTIFICATE-----"
        cases = [
            ("signature", "fixture.invalid", [corrupt, self.mid], anchors, "certificate signature failure"),
            ("hostname", "other.invalid", [self.affected_leaf, self.mid], anchors, "hostname mismatch"),
            ("expired authority", "fixture.invalid", [self.short_ca_leaf, self.short_mid], anchors,
             "error 10 at 1 depth lookup"),
            ("constraints", "fixture.invalid", [self.affected_leaf, self.mid],
             {check.fingerprint(self.root): (self.root, True)}, "constraints"),
            ("missing intermediate", "fixture.invalid", [self.affected_leaf], anchors,
             "unable to get local issuer certificate"),
        ]
        for label, host, pems, roots, reason in cases:
            with self.subTest(label=label):
                chrome = check.evaluate(host, pems, roots, self.bin,
                                        self.expired_clock(self.affected_leaf))["chrome_164_2027_03_15"]
                self.assertEqual(chrome["verdict"], "unresolved", chrome)
                self.assertIn(reason, chrome["reason"])


    def test_c7_rechecks_all_authority_dates_after_expiry_retry(self):
        original = check.cert_evidence
        now = self.expired_clock(self.affected_leaf)
        anchors = {check.fingerprint(self.root): (self.root, False)}
        for pem in (self.mid, self.root):
            for state, reason in (("missing", "validity dates are missing or unreadable"),
                                  ("future", "certificate is not yet valid"),
                                  ("expired", "certificate has expired")):
                def altered_dates(openssl, certificate, source, i):
                    cert = original(openssl, certificate, source, i)
                    if cert["sha256"] == check.fingerprint(pem):
                        if state == "missing":
                            cert["not_before"] = ""
                        elif state == "future":
                            cert["not_before"] = (now + dt.timedelta(days=1)).strftime("%b %d %H:%M:%S %Y GMT")
                        else:
                            cert["not_after"] = (now - dt.timedelta(days=1)).strftime("%b %d %H:%M:%S %Y GMT")
                    return cert
                # Fault injection specifically exercises the authority-date
                # guard after a genuine leaf-only error 10 and successful retry.
                with self.subTest(authority=check.fingerprint(pem), state=state):
                    with patch.object(check, "cert_evidence", side_effect=altered_dates):
                        result = check.evaluate("fixture.invalid", [self.affected_leaf, self.mid],
                                                anchors, self.bin, now)["chrome_164_2027_03_15"]
                    self.assertEqual(result["verdict"], "unresolved", result)
                    self.assertIn("Authority at depth", result["reason"])
                    self.assertIn(reason, result["reason"])
                    self.assertIn("error 10 at 0 depth", result["connection_error"])

    def test_time_bypass_is_limited_to_leaf_expiry_retry(self):
        for leaf, now, retries in ((self.clean_leaf, self.now, 0),
                                   (self.future_leaf, self.now, 0),
                                   (self.affected_leaf, self.expired_clock(self.affected_leaf), 1)):
            with self.subTest(leaf=check.fingerprint(leaf), now=now):
                with patch.object(check, "run", wraps=check.run) as calls:
                    anchors = {check.fingerprint(self.root): (self.root, False)}
                    check.evaluate("fixture.invalid", [leaf, self.mid], anchors, self.bin, now)
                verify = [call.args[1] for call in calls.call_args_list if call.args[1][0] == "verify"]
                self.assertEqual(len(verify), 1 + retries)
                self.assertIn("-attime", verify[0])
                self.assertNotIn("-no_check_time", verify[0])
                if retries:
                    self.assertIn("-no_check_time", verify[1])
                    self.assertNotIn("-attime", verify[1])


class OpenSSLVersionTests(unittest.TestCase):
    def test_non_openssl3_is_refused_by_fixture_and_live_entry_points(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "openssl"
            for version in ("LibreSSL 3.3.6", "OpenSSL 1.1.1w", "OpenSSL 4.0.0"):
                binary.write_text(f"#!/bin/sh\nprintf '%s\\n' '{version}'\n")
                binary.chmod(0o755)
                with self.subTest(version=version, entry="evaluate"):
                    with self.assertRaisesRegex(RuntimeError, "Refusing non-OpenSSL-3 binary"):
                        check.evaluate("fixture.invalid", [], {}, str(binary), dt.datetime.now(check.UTC))
                with self.subTest(version=version, entry="inspect"):
                    with patch.object(check, "run", wraps=check.run) as calls:
                        with self.assertRaisesRegex(RuntimeError, "Refusing non-OpenSSL-3 binary"):
                            check.inspect("primaworkflows.com", {}, str(binary), 1)
                    self.assertFalse(any("s_client" in call.args[1] for call in calls.call_args_list))
                with self.subTest(version=version, entry="cli"):
                    proc = subprocess.run([sys.executable, str(Path(check.__file__)),
                                           "primaworkflows.com", "--openssl", str(binary)],
                                          capture_output=True, text=True, timeout=10)
                    self.assertEqual(proc.returncode, 2, proc)
                    self.assertEqual(proc.stdout, "")
                    self.assertIn("Refusing non-OpenSSL-3 binary", proc.stderr)


if __name__ == "__main__":
    unittest.main()
