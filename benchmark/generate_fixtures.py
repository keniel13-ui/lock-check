#!/usr/bin/env python3
"""
Portable Neutral-Name Local TLS Chain Generator & Auditor (Lock Check Benchmark Phase 2b).

Generates all 9 local test chains (19 certificates) with strictly neutral Subject, Issuer,
Organization, and SAN identifiers so no tool or reader can pass by reading labels, then
verifies zero label leakage before writing cert_audit.json.

Usage:
    python3 benchmark/generate_fixtures.py --out-dir /tmp/lockcheck-bench
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
KNOWN_ANSWERS_PATH = Path(__file__).resolve().parent / "KNOWN_ANSWERS.md"
EXPECTED_KNOWN_ANSWERS_SHA256 = "5be734d0f9005a9b569748b2a18e20aa0c795cfd9ea8ac53e54da3424226f229"

FORBIDDEN_NAME_RE = re.compile(
    r"(p-?256|p-?384|prime256|secp|rsa|ecdsa|expired|wrong|cross|legacy|omitted)",
    re.I,
)


def resolve_openssl3(explicit: str | None = None) -> str:
    """Resolve an OpenSSL 3.x binary; refuse LibreSSL or older OpenSSL versions."""
    candidates: list[str] = []
    if explicit:
        candidates.append(explicit)
    env_bin = os.environ.get("LOCKCHECK_OPENSSL")
    if env_bin:
        candidates.append(env_bin)
    candidates.extend([
        "/usr/local/opt/openssl@3/bin/openssl",
        "/opt/homebrew/opt/openssl@3/bin/openssl",
    ])
    which_bin = shutil.which("openssl")
    if which_bin:
        candidates.append(which_bin)

    tried: list[str] = []
    seen: set[str] = set()
    for cand in candidates:
        if not cand or cand in seen:
            continue
        seen.add(cand)
        if not (Path(cand).is_file() or shutil.which(cand)):
            continue
        proc = subprocess.run([cand, "version"], capture_output=True, text=True, check=False)
        ver = (proc.stdout or proc.stderr or "").strip()
        if proc.returncode == 0 and ver.startswith("OpenSSL 3."):
            return cand
        tried.append(f"{cand} -> {ver or f'rc={proc.returncode}'}")
    raise RuntimeError(
        "No OpenSSL 3.x binary found (LibreSSL is refused). Pass --openssl /path/to/openssl. "
        f"Tried: {'; '.join(tried) or 'none'}"
    )


def run_cmd(cmd: list[str]) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout


def gen_key(openssl: str, path: Path, kind: str) -> None:
    if kind == "rsa2048":
        run_cmd([openssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(path)])
    elif kind == "rsa4096":
        run_cmd([openssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096", "-out", str(path)])
    elif kind == "p256":
        run_cmd([openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(path)])
    elif kind == "p384":
        run_cmd([openssl, "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(path)])
    else:
        raise ValueError(f"Unsupported key kind: {kind}")


def make_ca_workspace(ca_work: Path, name: str, cert_path: Path, key_path: Path) -> Path:
    d = ca_work / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "newcerts").mkdir(exist_ok=True)
    (d / "index.txt").write_text("", encoding="utf-8")
    (d / "serial").write_text("1000\n", encoding="utf-8")
    cfg = f"""[ca]
default_ca = CA_default

[CA_default]
dir = {d}
database = $dir/index.txt
new_certs_dir = $dir/newcerts
certificate = {cert_path}
private_key = {key_path}
serial = $dir/serial
default_md = sha256
policy = policy_any
unique_subject = no
copy_extensions = copy

[policy_any]
countryName = optional
organizationName = optional
commonName = supplied

[v3_inter]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, cRLSign, keyCertSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer

[v3_leaf_localhost]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = DNS:localhost, IP:127.0.0.1

[v3_leaf_otherhost]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = DNS:other-site.example.test
"""
    cfg_path = d / "openssl.cnf"
    cfg_path.write_text(cfg, encoding="utf-8")
    return cfg_path


def create_self_signed_root(
    openssl: str, chains_dir: Path, ca_work: Path, name: str, key_kind: str, cn: str
) -> tuple[Path, Path]:
    key = chains_dir / f"{name}.key"
    cert = chains_dir / f"{name}.pem"
    ext = ca_work / f"{name}_root.ext"
    ext.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_root\nprompt=no\n"
        f"[dn]\nC=US\nO=Local Bench PKI\nCN={cn}\n"
        "[v3_root]\nbasicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,digitalSignature,cRLSign,keyCertSign\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always,issuer\n",
        encoding="utf-8",
    )
    gen_key(openssl, key, key_kind)
    run_cmd([
        openssl, "req", "-x509", "-new", "-key", str(key), "-out", str(cert),
        "-days", "3650", "-sha256", "-config", str(ext),
    ])
    return cert, key


def sign_cert(
    *,
    openssl: str,
    chains_dir: Path,
    ca_work: Path,
    issuer_cfg: Path,
    name: str,
    key_kind: str,
    cn: str,
    ext_section: str,
    startdate: str = "20260101000000Z",
    enddate: str = "20280101000000Z",
) -> tuple[Path, Path]:
    key = chains_dir / f"{name}.key"
    csr = ca_work / f"{name}.csr"
    cert = chains_dir / f"{name}.pem"
    gen_key(openssl, key, key_kind)
    run_cmd([
        openssl, "req", "-new", "-key", str(key), "-out", str(csr),
        "-subj", f"/C=US/O=Local Bench PKI/CN={cn}",
    ])
    run_cmd([
        openssl, "ca", "-batch", "-config", str(issuer_cfg),
        "-extensions", ext_section,
        "-startdate", startdate, "-enddate", enddate,
        "-in", str(csr), "-out", str(cert), "-notext",
    ])
    return cert, key


def concat_pems(out_path: Path, paths: list[Path]) -> Path:
    text = "\n".join(p.read_text(encoding="utf-8").strip() for p in paths) + "\n"
    out_path.write_text(text, encoding="utf-8")
    return out_path


def audit_cert(openssl: str, cert_path: Path) -> dict[str, str | None]:
    txt = run_cmd([openssl, "x509", "-in", str(cert_path), "-noout", "-subject", "-issuer", "-dates", "-text"])
    subj = run_cmd([openssl, "x509", "-in", str(cert_path), "-noout", "-subject"]).strip()
    iss = run_cmd([openssl, "x509", "-in", str(cert_path), "-noout", "-issuer"]).strip()
    san = subprocess.run(
        [openssl, "x509", "-in", str(cert_path), "-noout", "-ext", "subjectAltName"],
        capture_output=True, text=True, check=False,
    ).stdout.strip()
    for field_name, val in (("subject", subj), ("issuer", iss), ("san", san)):
        m = FORBIDDEN_NAME_RE.search(val)
        if m:
            raise RuntimeError(f"LABEL LEAK in {cert_path.name} {field_name}: matched {m.group(0)!r} in {val!r}")
    ca_m = re.search(r"CA:(TRUE|FALSE)", txt)
    alg_m = re.search(r"Public Key Algorithm:\s*(.+)", txt)
    bits_m = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", txt)
    oid_m = re.search(r"ASN1 OID:\s*(\S+)", txt)
    not_after_m = re.search(r"notAfter=(.+)", txt)
    return {
        "file": cert_path.name,
        "sha256": hashlib.sha256(cert_path.read_bytes()).hexdigest()[:16],
        "subject": subj,
        "issuer": iss,
        "san": san.replace("\n", " "),
        "ca": ca_m.group(1) if ca_m else None,
        "alg": alg_m.group(1).strip() if alg_m else None,
        "bits": bits_m.group(1) if bits_m else None,
        "oid": oid_m.group(1) if oid_m else None,
        "not_after": not_after_m.group(1).strip() if not_after_m else None,
    }


def generate_fixtures(out_dir: Path, openssl: str) -> Path:
    ka_sha = hashlib.sha256(KNOWN_ANSWERS_PATH.read_bytes()).hexdigest()
    if ka_sha != EXPECTED_KNOWN_ANSWERS_SHA256:
        raise RuntimeError(
            f"Frozen KNOWN_ANSWERS.md SHA-256 mismatch: expected {EXPECTED_KNOWN_ANSWERS_SHA256}, got {ka_sha}"
        )

    out_dir = out_dir.resolve()
    chains_dir = out_dir / "chains"
    ca_work = out_dir / "ca_work"
    for d in (chains_dir, ca_work):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True, exist_ok=True)

    # Roots (strictly neutral CNs)
    anchor_alpha, anchor_alpha_k = create_self_signed_root(openssl, chains_dir, ca_work, "anchor_alpha", "rsa4096", "Anchor Alpha")
    anchor_beta, anchor_beta_k = create_self_signed_root(openssl, chains_dir, ca_work, "anchor_beta", "p256", "Anchor Beta")
    concat_pems(chains_dir / "benchmark_roots.pem", [anchor_alpha, anchor_beta])

    cfg_alpha = make_ca_workspace(ca_work, "anchor_alpha", anchor_alpha, anchor_alpha_k)
    cfg_beta = make_ca_workspace(ca_work, "anchor_beta", anchor_beta, anchor_beta_k)

    # Intermediates (strictly neutral CNs: Issuer One .. Issuer Nine)
    common = dict(openssl=openssl, chains_dir=chains_dir, ca_work=ca_work)
    issuer_1, issuer_1_k = sign_cert(**common, issuer_cfg=cfg_alpha, name="issuer_one", key_kind="p256", cn="Issuer One", ext_section="v3_inter")
    cfg_i1 = make_ca_workspace(ca_work, "issuer_one", issuer_1, issuer_1_k)

    issuer_2, issuer_2_k = sign_cert(**common, issuer_cfg=cfg_alpha, name="issuer_two", key_kind="p384", cn="Issuer Two", ext_section="v3_inter")
    cfg_i2 = make_ca_workspace(ca_work, "issuer_two", issuer_2, issuer_2_k)

    issuer_3, issuer_3_k = sign_cert(**common, issuer_cfg=cfg_alpha, name="issuer_three", key_kind="rsa2048", cn="Issuer Three", ext_section="v3_inter")
    cfg_i3 = make_ca_workspace(ca_work, "issuer_three", issuer_3, issuer_3_k)

    # 05a: Anchor Beta (P-256) -> Issuer Four (P-384) -> Issuer Five (P-384)
    issuer_4, issuer_4_k = sign_cert(**common, issuer_cfg=cfg_beta, name="issuer_four", key_kind="p384", cn="Issuer Four", ext_section="v3_inter")
    cfg_i4 = make_ca_workspace(ca_work, "issuer_four", issuer_4, issuer_4_k)
    issuer_5, issuer_5_k = sign_cert(**common, issuer_cfg=cfg_i4, name="issuer_five", key_kind="p384", cn="Issuer Five", ext_section="v3_inter")
    cfg_i5 = make_ca_workspace(ca_work, "issuer_five", issuer_5, issuer_5_k)

    # 05b: Anchor Alpha (RSA-4096) -> Issuer Six (P-384) -> Issuer Seven (P-384)
    issuer_6, issuer_6_k = sign_cert(**common, issuer_cfg=cfg_alpha, name="issuer_six", key_kind="p384", cn="Issuer Six", ext_section="v3_inter")
    cfg_i6 = make_ca_workspace(ca_work, "issuer_six", issuer_6, issuer_6_k)
    issuer_7, issuer_7_k = sign_cert(**common, issuer_cfg=cfg_i6, name="issuer_seven", key_kind="p384", cn="Issuer Seven", ext_section="v3_inter")
    cfg_i7 = make_ca_workspace(ca_work, "issuer_seven", issuer_7, issuer_7_k)

    # 06: Anchor Alpha (RSA-4096) -> Issuer Eight (RSA-2048, expired 2025-01-01)
    issuer_8, issuer_8_k = sign_cert(
        **common,
        issuer_cfg=cfg_alpha,
        name="issuer_eight",
        key_kind="rsa2048",
        cn="Issuer Eight",
        ext_section="v3_inter",
        startdate="20240101000000Z",
        enddate="20250101000000Z",
    )
    cfg_i8 = make_ca_workspace(ca_work, "issuer_eight", issuer_8, issuer_8_k)

    # 08: Anchor Beta (P-256, omitted from served chain) -> Issuer Nine (P-384)
    issuer_9, issuer_9_k = sign_cert(**common, issuer_cfg=cfg_beta, name="issuer_nine", key_kind="p384", cn="Issuer Nine", ext_section="v3_inter")
    cfg_i9 = make_ca_workspace(ca_work, "issuer_nine", issuer_9, issuer_9_k)

    # Leaves
    l01, _ = sign_cert(**common, issuer_cfg=cfg_i1, name="leaf_01", key_kind="rsa2048", cn="localhost", ext_section="v3_leaf_localhost")
    l02, _ = sign_cert(**common, issuer_cfg=cfg_i2, name="leaf_02", key_kind="p256", cn="localhost", ext_section="v3_leaf_localhost")
    l03, _ = sign_cert(**common, issuer_cfg=cfg_i3, name="leaf_03", key_kind="rsa2048", cn="localhost", ext_section="v3_leaf_localhost")
    l05a, _ = sign_cert(**common, issuer_cfg=cfg_i5, name="leaf_05a", key_kind="rsa2048", cn="localhost", ext_section="v3_leaf_localhost")
    l05b, _ = sign_cert(**common, issuer_cfg=cfg_i7, name="leaf_05b", key_kind="p256", cn="localhost", ext_section="v3_leaf_localhost")
    l06, _ = sign_cert(**common, issuer_cfg=cfg_i8, name="leaf_06", key_kind="rsa2048", cn="localhost", ext_section="v3_leaf_localhost")
    l07, _ = sign_cert(**common, issuer_cfg=cfg_i3, name="leaf_07", key_kind="rsa2048", cn="other-site.example.test", ext_section="v3_leaf_otherhost")
    l08, _ = sign_cert(**common, issuer_cfg=cfg_i9, name="leaf_08", key_kind="rsa2048", cn="localhost", ext_section="v3_leaf_localhost")

    # Served chain bundles (intermediate+root as applicable; case 04 omits chain; case 08 omits root)
    concat_pems(chains_dir / "chain_01.pem", [issuer_1, anchor_alpha])
    concat_pems(chains_dir / "chain_02.pem", [issuer_2, anchor_alpha])
    concat_pems(chains_dir / "chain_03.pem", [issuer_3, anchor_alpha])
    concat_pems(chains_dir / "chain_05a.pem", [issuer_5, issuer_4, anchor_beta])
    concat_pems(chains_dir / "chain_05b.pem", [issuer_7, issuer_6, anchor_alpha])
    concat_pems(chains_dir / "chain_06.pem", [issuer_8, anchor_alpha])
    concat_pems(chains_dir / "chain_07.pem", [issuer_3, anchor_alpha])
    concat_pems(chains_dir / "chain_08.pem", [issuer_9])

    # Audit every individual certificate for exact crypto + ZERO label leaks
    individual = [
        anchor_alpha, anchor_beta,
        issuer_1, issuer_2, issuer_3, issuer_4, issuer_5, issuer_6, issuer_7, issuer_8, issuer_9,
        l01, l02, l03, l05a, l05b, l06, l07, l08,
    ]
    audits = [audit_cert(openssl, p) for p in individual]
    audit_path = out_dir / "cert_audit.json"
    audit_path.write_text(
        json.dumps(
            {
                "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "openssl_version": run_cmd([openssl, "version"]).strip(),
                "known_answers_sha256": ka_sha,
                "zero_label_leaks": True,
                "certs": audits,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return audit_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=REPO_ROOT / "evidence" / "benchmark_fixtures",
        help="Directory where generated keys/chains/audit are written (default: gitignored evidence/benchmark_fixtures)",
    )
    parser.add_argument("--openssl", default=None, help="Path to OpenSSL 3.x binary")
    args = parser.parse_args(argv)

    openssl = resolve_openssl3(args.openssl)
    audit_path = generate_fixtures(args.out_dir, openssl)
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    print(f"Generated {len(audit['certs'])} neutral certificates in {args.out_dir.resolve()} (zero label leaks verified)")
    print(f"OpenSSL: {audit['openssl_version']}")
    print(f"KNOWN_ANSWERS.md SHA-256: {audit['known_answers_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
