import datetime as dt
import json
from pathlib import Path
import re
import shutil
import subprocess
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

        def issue(label, curve, issuer=None, *, ca=True):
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
            command("x509", "-req", "-in", f"{label}.csr", *signing, "-days", "40",
                    "-extfile", f"{label}.ext", "-out", f"{label}.pem")
            return (cwd / f"{label}.pem").read_text().strip()

        cls.root = issue("root384", "secp384r1")
        cls.root256 = issue("root256", "prime256v1")
        cls.mid = issue("mid256", "prime256v1", "root384")
        cls.affected_leaf = issue("affected_leaf", "secp384r1", "mid256", ca=False)
        cls.clean_leaf = issue("clean_leaf", "prime256v1", "root384", ca=False)
        cls.root256_leaf = issue("root256_leaf", "secp384r1", "root256", ca=False)

    def check(self, *pems, roots=None, host="fixture.invalid"):
        anchors = {check.fingerprint(pem): (pem, False)
                   for pem in ([self.root] if roots is None else roots)}
        return check.evaluate(host, pems, anchors, self.bin, self.now)

    def test_1_exact_pin_and_metadata_selects_only_roots(self):
        result = self.check(self.clean_leaf)
        self.assertRegex(result["chromium_commit"], r"^[0-9a-f]{40}$")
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


if __name__ == "__main__":
    unittest.main()
