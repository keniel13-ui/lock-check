#!/usr/bin/env python3
"""
Portable Local Benchmark Runner (Lock Check Benchmark Phase 2b).

Serves the 9 neutral-name local TLS chains on 127.0.0.1:<port-base..+8>, runs lock_check.py
and the 3 OpenSSL one-liners out of the box (plus optional third-party tools when explicitly
provided), verifies lock_check.py against KNOWN_ANSWERS.md expectations, saves JSON results
under <fixtures-dir>/results.json, and tears down all s_server listeners cleanly on exit.

Usage:
    python3 benchmark/generate_fixtures.py --out-dir /tmp/lockcheck-bench
    python3 benchmark/run_benchmark.py --fixtures-dir /tmp/lockcheck-bench
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from generate_fixtures import (
    EXPECTED_KNOWN_ANSWERS_SHA256,
    KNOWN_ANSWERS_PATH,
    REPO_ROOT,
    resolve_openssl3,
)

LOCK_CHECK_PY = REPO_ROOT / "lock_check.py"

CASES: list[tuple[str, int, str, str, str | None, str, str]] = [
    # (case_id, port_offset, leaf, key, chain, expected_lockcheck_verdict, expected_verify_prefix)
    ("01_p256_ca", 0, "leaf_01.pem", "leaf_01.key", "chain_01.pem", "affected", "0 (ok)"),
    ("02_p384_ca_p256_leaf", 1, "leaf_02.pem", "leaf_02.key", "chain_02.pem", "not affected", "0 (ok)"),
    ("03_rsa_chain", 2, "leaf_03.pem", "leaf_03.key", "chain_03.pem", "not affected", "0 (ok)"),
    ("04_incomplete_chain", 3, "leaf_03.pem", "leaf_03.key", None, "unresolved", "21"),
    ("05a_cross_signed_p256_root", 4, "leaf_05a.pem", "leaf_05a.key", "chain_05a.pem", "affected", "0 (ok)"),
    ("05b_cross_signed_clean_rsa", 5, "leaf_05b.pem", "leaf_05b.key", "chain_05b.pem", "not affected", "0 (ok)"),
    ("06_expired_intermediate", 6, "leaf_06.pem", "leaf_06.key", "chain_06.pem", "unresolved", "10"),
    ("07_wrong_hostname", 7, "leaf_07.pem", "leaf_07.key", "chain_07.pem", "unresolved", "62"),
    ("08_omitted_p256_root_in_store", 8, "leaf_08.pem", "leaf_08.key", "chain_08.pem", "affected", "0 (ok)"),
]


def wait_port(host: str, port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"openssl s_server did not listen on {host}:{port}")


def build_p256check_store(roots_pem: Path, out_json: Path) -> Path:
    text = roots_pem.read_text(encoding="utf-8")
    pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
    anchors = []
    for pem in pems:
        b64_der = "".join(line.strip() for line in pem.splitlines() if not line.startswith("-----"))
        base64.b64decode(b64_der)
        anchors.append({"der": b64_der})
    payload = {
        "version_major": 999,
        "fetched": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"),
        "anchors": anchors,
    }
    out_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return out_json


def run_shell(cmd: str, env: dict[str, str], timeout: int = 30) -> dict[str, Any]:
    proc = subprocess.run(["/bin/sh", "-c", cmd], env=env, capture_output=True, text=True, timeout=timeout, check=False)
    return {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}


def run_argv(argv: list[str], env: dict[str, str], timeout: int = 90) -> dict[str, Any]:
    proc = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    return {"returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fixtures-dir",
        type=Path,
        default=REPO_ROOT / "evidence" / "benchmark_fixtures",
        help="Directory created by benchmark/generate_fixtures.py",
    )
    parser.add_argument("--openssl", default=None, help="Path to OpenSSL 3.x binary")
    parser.add_argument("--port-base", type=int, default=18541, help="Base localhost port for the 9 listeners (default: 18541)")
    parser.add_argument("--p256check-dir", type=Path, default=None, help="Optional path to MFaiqKhan/p256check checkout")
    parser.add_argument("--check-p256-ca", type=Path, default=None, help="Optional path to belgianbeer/check-p256-ca script")
    parser.add_argument("--testssl", type=Path, default=None, help="Optional path to testssl.sh executable")
    args = parser.parse_args(argv)

    ka_sha = hashlib.sha256(KNOWN_ANSWERS_PATH.read_bytes()).hexdigest()
    if ka_sha != EXPECTED_KNOWN_ANSWERS_SHA256:
        raise RuntimeError(
            f"Frozen KNOWN_ANSWERS.md SHA-256 mismatch: expected {EXPECTED_KNOWN_ANSWERS_SHA256}, got {ka_sha}"
        )

    openssl = resolve_openssl3(args.openssl)
    fixtures_dir = args.fixtures_dir.resolve()
    chains_dir = fixtures_dir / "chains"
    roots_bundle = chains_dir / "benchmark_roots.pem"
    if not roots_bundle.is_file():
        raise SystemExit(
            f"Missing {roots_bundle}. Run `python3 benchmark/generate_fixtures.py --out-dir {fixtures_dir}` first."
        )

    ev_dir = fixtures_dir / "lockcheck_evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)

    p256_store: Path | None = None
    if args.p256check_dir is not None:
        p256_store = build_p256check_store(roots_bundle, fixtures_dir / "p256check_roots.json")

    git_head = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=False,
    ).stdout.strip() or "unknown"

    base_env = dict(os.environ)
    openssl_dir = str(Path(openssl).resolve().parent)
    base_env["PATH"] = f"{openssl_dir}:{base_env.get('PATH', '')}"

    procs: list[subprocess.Popen[str]] = []
    results: dict[str, dict[str, Any]] = {}
    extra_checks: dict[str, Any] = {}
    mismatches: list[str] = []

    try:
        for cid, offset, leaf, key, chain, _, _ in CASES:
            port = args.port_base + offset
            cmd = [
                openssl, "s_server",
                "-accept", f"127.0.0.1:{port}",
                "-cert", str(chains_dir / leaf),
                "-key", str(chains_dir / key),
                "-www",
                "-quiet",
            ]
            if chain is not None:
                cmd.extend(["-cert_chain", str(chains_dir / chain)])
            p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True)
            procs.append(p)
            wait_port("127.0.0.1", port)

        for cid, offset, _leaf, _key, _chain, exp_verdict, exp_verify in CASES:
            port = args.port_base + offset
            target = f"localhost:{port}"

            # 1. Lock Check (README mode with SSL_CERT_FILE)
            lc_env = dict(base_env)
            lc_env["SSL_CERT_FILE"] = str(roots_bundle)
            case_ev = ev_dir / cid
            case_ev.mkdir(parents=True, exist_ok=True)
            res_lc = run_argv(
                [
                    sys.executable, str(LOCK_CHECK_PY),
                    "--openssl", openssl,
                    "--out-dir", str(case_ev),
                    "--timeout", "10",
                    "--json", target,
                ],
                env=lc_env,
                timeout=30,
            )
            lc_parsed = json.loads(res_lc["stdout"])["results"][0] if res_lc["returncode"] == 0 else None
            c1 = (lc_parsed or {}).get("column1_chrome_2027_03_15", {})
            got_verdict = c1.get("verdict")
            got_verify = str(c1.get("verify_return") or "")
            verdict_ok = got_verdict == exp_verdict
            verify_ok = got_verify.startswith(exp_verify) or (f"num={exp_verify}" in got_verify)
            if not (verdict_ok and verify_ok):
                mismatches.append(
                    f"{cid}: expected ({exp_verdict}, {exp_verify}), got ({got_verdict}, {got_verify})"
                )

            # 2. OpenSSL One-Liner #1: crl2pkcs7 | pkcs7 (Alan West / ChillSSL)
            cmd_o1 = (
                f'"{openssl}" s_client -connect {target} -servername localhost -showcerts </dev/null 2>/dev/null '
                f'| "{openssl}" crl2pkcs7 -nocrl -certfile /dev/stdin '
                f'| "{openssl}" pkcs7 -print_certs -text -noout '
                f'| grep -E "Issuer:|Subject:|Public-Key|ASN1 OID"'
            )
            res_o1 = run_shell(cmd_o1, env=base_env)

            # 3. OpenSSL One-Liner #2: awk + openssl x509 (Antonio Cortes)
            cmd_o2 = (
                f'"{openssl}" s_client -connect {target} -servername localhost -showcerts </dev/null 2>/dev/null '
                f'| awk -v cmd=\'{openssl} x509 -noout -subject -text | grep -E "subject=|ASN1 OID"\' '
                f'\'/BEGIN CERT/{{c=""}} {{c=c $0 "\\n"}} /END CERT/{{printf "%s", c | cmd; close(cmd)}}\''
            )
            res_o2 = run_shell(cmd_o2, env=base_env)

            # 4. Diagnostic #2b: naive s_client -showcerts | openssl x509 (safeguard.sh general guide)
            cmd_o2b = (
                f'echo | "{openssl}" s_client -connect {target} -servername localhost -showcerts 2>/dev/null '
                f'| "{openssl}" x509 -noout -text '
                f'| grep -E "Subject:|Issuer:|Public-Key|ASN1 OID|NIST CURVE"'
            )
            res_o2b = run_shell(cmd_o2b, env=base_env)

            row: dict[str, Any] = {
                "endpoint": target,
                "lock_check": {
                    "returncode": res_lc["returncode"],
                    "verdict": got_verdict,
                    "expected_verdict": exp_verdict,
                    "verify_return": got_verify,
                    "expected_verify": exp_verify,
                    "match": bool(verdict_ok and verify_ok),
                    "reason": c1.get("reason"),
                    "deciding_cert": c1.get("deciding_cert"),
                },
                "openssl_crl2pkcs7": {
                    "returncode": res_o1["returncode"],
                    "p256_hits": len(re.findall(r"prime256v1|P-256", res_o1["stdout"], re.I)),
                    "stdout": res_o1["stdout"],
                },
                "openssl_awk_x509": {
                    "returncode": res_o2["returncode"],
                    "p256_hits": len(re.findall(r"prime256v1|P-256", res_o2["stdout"], re.I)),
                    "stdout": res_o2["stdout"],
                },
                "openssl_naive_x509": {
                    "returncode": res_o2b["returncode"],
                    "p256_hits": len(re.findall(r"prime256v1|P-256", res_o2b["stdout"], re.I)),
                    "stdout": res_o2b["stdout"],
                },
            }

            if args.p256check_dir is not None and p256_store is not None:
                p256_def_env = dict(base_env)
                p256_def_env["PYTHONPATH"] = str(args.p256check_dir.resolve())
                res_def = run_argv([sys.executable, "-m", "p256check", "--quick", "--json", target], env=p256_def_env, timeout=30)
                p256_cus_env = dict(p256_def_env)
                p256_cus_env["P256CHECK_ROOT_STORE"] = str(p256_store)
                p256_cus_env["P256CHECK_MS_ROOT_STORE"] = str(p256_store)
                res_cus = run_argv([sys.executable, "-m", "p256check", "--quick", "--json", target], env=p256_cus_env, timeout=30)
                row["p256check_default"] = json.loads(res_def["stdout"]) if res_def["stdout"].strip().startswith("{") else res_def
                row["p256check_custom"] = json.loads(res_cus["stdout"]) if res_cus["stdout"].strip().startswith("{") else res_cus

            if args.check_p256_ca is not None:
                bb_env = dict(base_env)
                bb_env["CA_BUNDLE"] = str(roots_bundle)
                row["check_p256_ca"] = run_argv(["/bin/sh", str(args.check_p256_ca.resolve()), target], env=bb_env, timeout=30)

            if args.testssl is not None:
                row["testssl"] = run_argv(
                    [
                        str(args.testssl.resolve()), "-S", "--quiet", "--color", "0",
                        "--warnings", "off", "--nodns", "min", "--add-ca", str(roots_bundle), target,
                    ],
                    env=base_env,
                    timeout=180,
                )

            results[cid] = row
            print(
                f"{cid:30s} | lock_check={str(got_verdict):12s} | verify={got_verify:42s} | "
                f"o1_p256={row['openssl_crl2pkcs7']['p256_hits']} | o2_p256={row['openssl_awk_x509']['p256_hits']} | "
                f"{'OK' if row['lock_check']['match'] else 'MISMATCH'}",
                flush=True,
            )

        if args.check_p256_ca is not None:
            extra_checks["check_p256_ca_08_default_store"] = run_argv(
                ["/bin/sh", str(args.check_p256_ca.resolve()), f"localhost:{args.port_base + 8}"],
                env=base_env,
                timeout=30,
            )
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()

    out = {
        "run_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_head": git_head,
        "openssl_binary": openssl,
        "known_answers_sha256": ka_sha,
        "lock_check_matches": sum(1 for r in results.values() if r["lock_check"]["match"]),
        "total_cases": len(CASES),
        "results": results,
        "extra_checks": extra_checks,
    }
    out_path = fixtures_dir / "results.json"
    out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(
        f"\nSaved {out_path} (sha256={hashlib.sha256(out_path.read_bytes()).hexdigest()[:16]}...) "
        f"| lock_check matched {out['lock_check_matches']}/{out['total_cases']} frozen expectations"
    )
    if mismatches:
        print("MISMATCHES:\n  " + "\n  ".join(mismatches), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
