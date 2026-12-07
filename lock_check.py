#!/usr/bin/env python3
"""
LOCK CHECK v0 — Chrome March 15, 2027 ECDSA P-256 CA checker + TLS 1.3 ML-KEM probe.

Contract source: /Users/kenielmaldonado/agent_outputs/AETHAR_1365_LOCKCHECK_RULE_2026-12-05.md
Primary sources:
  - Chrome Root Program (CCADB public list, Dec 3, 2026):
    https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o
  - Chrome Security Team blog (Dec 3, 2026):
    https://blog.google/security/keeping-https-connections-safe-in-chrome/

Rules:
  1. Column 1 (Chrome March 15, 2027, Chrome 164+):
     - "affected" if ANY CA certificate (CA:TRUE) in the chain uses ECDSA P-256
       (NIST P-256 / prime256v1 / secp256r1).
     - Leaf certificates (CA:FALSE) NEVER trigger "affected".
     - Any chain that cannot be completely read/verified (without an already-seen
       P-256 CA) is "unresolved", NEVER "not affected".
     - Fix line appears ONLY on "affected", word-for-word from Google's Dec 3, 2026 text.
  2. Column 2 (Post-quantum key exchange, strictly separate from Column 1):
     - Independent TLS 1.3 handshake offering X25519MLKEM768 (with classical fallback).
     - Reports "yes" / "no" / "unknown". Never blended into Column 1.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

DEFAULT_OPENSSL = "/usr/local/opt/openssl@3/bin/openssl"
PQ_TARGET_GROUP = "X25519MLKEM768"
PQ_OFFER_GROUPS = "X25519MLKEM768:X25519:P-256"

GOOGLE_FIX_LINE = (
    "Website operators can check if any certificate in their chain has an ECDSA P-256 CA key. "
    "If so, they should work with their CA or hosting provider to acquire and install a "
    "replacement certificate before March 15, 2027."
)

PEM_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)


@dataclasses.dataclass
class CertInfo:
    source: str  # "served" or "trust_store"
    index: int
    subject: str
    issuer: str
    text_subject: str
    text_issuer: str
    sha256: str
    not_before: str
    not_after: str
    is_ca: bool | None
    key_type: str
    key_bits: int | None
    ec_curve: str | None
    ec_oid: str | None
    is_p256: bool
    is_p256_ca: bool
    parse_ok: bool
    parse_error: str | None = None

    @property
    def key_summary(self) -> str:
        if self.key_type == "ECDSA":
            curve = self.ec_curve or self.ec_oid or "unknown-curve"
            oid = f" ({self.ec_oid})" if self.ec_oid and self.ec_oid != curve else ""
            return f"ECDSA {curve}{oid}"
        if self.key_type and self.key_bits:
            return f"{self.key_type}-{self.key_bits}"
        return self.key_type or "unknown"

    @property
    def is_self_signed(self) -> bool:
        return bool(self.text_subject and self.text_subject == self.text_issuer)


@dataclasses.dataclass
class Column1Result:
    verdict: str  # "affected" | "not affected" | "unresolved"
    reason: str
    deciding_cert: dict[str, Any] | None
    fix_line: str | None


@dataclasses.dataclass
class Column2Result:
    verdict: str  # "yes" | "no" | "unknown"
    protocol: str | None
    negotiated_group: str | None
    detail: str


def normalize_dn(dn: str) -> str:
    """Normalize OpenSSL X509_print_ex Subject/Issuer text for exact matching."""
    return re.sub(r"\s+", " ", dn.strip())


def normalize_target(raw: str, default_port: int = 443) -> tuple[str, int]:
    """Parse a hostname, host:port, or URL into (host, port)."""
    s = raw.strip()
    if not s:
        raise ValueError("Empty target")
    if "://" in s:
        parsed = urlparse(s)
        host = parsed.hostname or ""
        port = parsed.port or default_port
    else:
        # Handle bare host or host:port (non-IPv6 or bracketed IPv6)
        s = s.split("/", 1)[0]
        if s.startswith("["):
            m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", s)
            if not m:
                raise ValueError(f"Invalid target: {raw!r}")
            host = m.group(1)
            port = int(m.group(2)) if m.group(2) else default_port
        elif ":" in s:
            host, p_str = s.rsplit(":", 1)
            if not p_str.isdigit():
                raise ValueError(f"Invalid port in target: {raw!r}")
            port = int(p_str)
        else:
            host = s
            port = default_port
    host = host.strip().rstrip(".")
    if not host or any(c.isspace() for c in host):
        raise ValueError(f"Invalid hostname: {raw!r}")
    if not (1 <= port <= 65535):
        raise ValueError(f"Port out of range: {port}")
    return host, port


def verify_openssl_binary(openssl_bin: str) -> tuple[str, Path | None]:
    """Ensure openssl_bin is OpenSSL 3.x with X25519MLKEM768 support (never LibreSSL)."""
    if not Path(openssl_bin).is_file():
        raise RuntimeError(f"OpenSSL binary not found: {openssl_bin}")

    ver = subprocess.run(
        [openssl_bin, "version"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    version_str = (ver.stdout or ver.stderr).strip()
    if not version_str.startswith("OpenSSL 3."):
        raise RuntimeError(
            f"Refusing non-OpenSSL-3 binary ({openssl_bin}): {version_str}"
        )

    groups = subprocess.run(
        [openssl_bin, "list", "-tls-groups"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if PQ_TARGET_GROUP not in (groups.stdout or ""):
        raise RuntimeError(
            f"OpenSSL binary {openssl_bin} ({version_str}) does not list {PQ_TARGET_GROUP}"
        )

    dir_out = subprocess.run(
        [openssl_bin, "version", "-d"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    ca_file: Path | None = None
    m = re.search(r'OPENSSLDIR:\s*"([^"]+)"', dir_out.stdout or "")
    if m:
        candidate = Path(m.group(1)) / "cert.pem"
        if candidate.is_file():
            ca_file = candidate

    return version_str, ca_file


def parse_cert_text_fields(
    cert_text: str,
    *,
    source: str,
    index: int,
    subject_line: str = "",
    issuer_line: str = "",
    sha256: str = "",
    not_before: str = "",
    not_after: str = "",
) -> CertInfo:
    """Parse structured certificate attributes from OpenSSL x509/pkcs7 -text output."""
    m_sub = re.search(r"^\s*Subject:\s*(.+)$", cert_text, re.M)
    m_iss = re.search(r"^\s*Issuer:\s*(.+)$", cert_text, re.M)
    text_subject = normalize_dn(m_sub.group(1)) if m_sub else ""
    text_issuer = normalize_dn(m_iss.group(1)) if m_iss else ""

    subject = subject_line.strip() or text_subject
    issuer = issuer_line.strip() or text_issuer

    if not not_before:
        m_nb = re.search(r"^\s*Not Before:\s*(.+)$", cert_text, re.M)
        not_before = m_nb.group(1).strip() if m_nb else ""
    if not not_after:
        m_na = re.search(r"^\s*Not After\s*:\s*(.+)$", cert_text, re.M)
        not_after = m_na.group(1).strip() if m_na else ""

    # Basic Constraints: extract specifically from the X509v3 Basic Constraints block
    is_ca: bool | None = None
    bc_match = re.search(
        r"X509v3 Basic Constraints:.*?\n\s*([^\n]+)",
        cert_text,
        re.I,
    )
    if bc_match:
        bc_val = bc_match.group(1)
        if re.search(r"\bCA\s*:\s*TRUE\b", bc_val, re.I):
            is_ca = True
        elif re.search(r"\bCA\s*:\s*FALSE\b", bc_val, re.I):
            is_ca = False
    else:
        # RFC 5280: absent Basic Constraints on a v3 end-entity cert means not a CA
        # Only mark False if cert actually parsed cleanly with Subject Public Key Info.
        if "Subject Public Key Info:" in cert_text:
            is_ca = False

    # Subject Public Key Info block (avoid matching signature algorithm or extensions)
    spki_match = re.search(
        r"Subject Public Key Info:(.*?)(?:^\s*X509v3 extensions:|^\s*Signature Algorithm:|\Z)",
        cert_text,
        re.S | re.M,
    )
    spki = spki_match.group(1) if spki_match else ""

    alg_match = re.search(r"Public Key Algorithm:\s*([^\n]+)", spki)
    raw_alg = alg_match.group(1).strip() if alg_match else ""
    bits_match = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", spki)
    key_bits = int(bits_match.group(1)) if bits_match else None

    ec_curve: str | None = None
    ec_oid: str | None = None
    key_type = "unknown"

    alg_low = raw_alg.lower()
    if "id-ecpublickey" in alg_low:
        key_type = "ECDSA"
        m_curve = re.search(r"NIST CURVE:\s*([^\s\n]+)", spki)
        m_oid = re.search(r"ASN1 OID:\s*([^\s\n]+)", spki)
        ec_curve = m_curve.group(1).strip() if m_curve else None
        ec_oid = m_oid.group(1).strip() if m_oid else None
    elif "rsaencryption" in alg_low or "rsassa-pss" in alg_low:
        key_type = "RSA"
    elif "ed25519" in alg_low:
        key_type = "Ed25519"
    elif "ed448" in alg_low:
        key_type = "Ed448"
    elif raw_alg:
        key_type = raw_alg

    is_p256 = (
        key_type == "ECDSA"
        and (
            (ec_curve is not None and ec_curve.upper() == "P-256")
            or (ec_oid is not None and ec_oid.lower() in {"prime256v1", "secp256r1"})
        )
    )

    parse_ok = bool(subject and raw_alg and is_ca is not None)
    parse_error: str | None = None
    if not parse_ok:
        parse_error = "Missing required Subject, Public Key Algorithm, or Basic Constraints"
    elif key_type == "ECDSA" and not (ec_curve or ec_oid):
        parse_ok = False
        parse_error = "ECDSA public key present but curve/OID could not be read"

    is_p256_ca = bool(is_ca is True and is_p256)

    return CertInfo(
        source=source,
        index=index,
        subject=subject,
        issuer=issuer,
        text_subject=text_subject,
        text_issuer=text_issuer,
        sha256=sha256,
        not_before=not_before,
        not_after=not_after,
        is_ca=is_ca,
        key_type=key_type,
        key_bits=key_bits,
        ec_curve=ec_curve,
        ec_oid=ec_oid,
        is_p256=is_p256,
        is_p256_ca=is_p256_ca,
        parse_ok=parse_ok,
        parse_error=parse_error,
    )


def parse_pem_cert(pem: str, openssl_bin: str, *, source: str, index: int) -> CertInfo:
    """Run openssl x509 on a single PEM certificate and return structured CertInfo."""
    proc = subprocess.run(
        [
            openssl_bin,
            "x509",
            "-noout",
            "-subject",
            "-issuer",
            "-fingerprint",
            "-sha256",
            "-dates",
            "-text",
        ],
        input=pem,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if proc.returncode != 0:
        return CertInfo(
            source=source,
            index=index,
            subject="",
            issuer="",
            text_subject="",
            text_issuer="",
            sha256="",
            not_before="",
            not_after="",
            is_ca=None,
            key_type="unknown",
            key_bits=None,
            ec_curve=None,
            ec_oid=None,
            is_p256=False,
            is_p256_ca=False,
            parse_ok=False,
            parse_error=(proc.stderr or "openssl x509 failed").strip(),
        )

    out = proc.stdout
    m_sub = re.search(r"^subject=(.+)$", out, re.M)
    m_iss = re.search(r"^issuer=(.+)$", out, re.M)
    m_fp = re.search(r"^sha256 Fingerprint=(.+)$", out, re.M | re.I)
    m_nb = re.search(r"^notBefore=(.+)$", out, re.M)
    m_na = re.search(r"^notAfter=(.+)$", out, re.M)

    return parse_cert_text_fields(
        out,
        source=source,
        index=index,
        subject_line=m_sub.group(1).strip() if m_sub else "",
        issuer_line=m_iss.group(1).strip() if m_iss else "",
        sha256=m_fp.group(1).strip() if m_fp else "",
        not_before=m_nb.group(1).strip() if m_nb else "",
        not_after=m_na.group(1).strip() if m_na else "",
    )


def load_trust_store_index(
    openssl_bin: str, ca_file: Path | None
) -> dict[str, list[tuple[CertInfo, str]]]:
    """Load trust-store roots once, indexed by normalized X509_print_ex Subject."""
    index: dict[str, list[tuple[CertInfo, str]]] = {}
    if not ca_file or not ca_file.is_file():
        return index

    raw_pem = ca_file.read_text(encoding="utf-8", errors="replace")
    pems = PEM_RE.findall(raw_pem)
    if not pems:
        return index

    p1 = subprocess.run(
        [openssl_bin, "crl2pkcs7", "-nocrl", "-certfile", str(ca_file)],
        capture_output=True,
        timeout=15,
        check=False,
    )
    if p1.returncode != 0:
        return index

    p2 = subprocess.run(
        [openssl_bin, "pkcs7", "-print_certs", "-text", "-noout"],
        input=p1.stdout,
        capture_output=True,
        timeout=15,
        check=False,
    )
    if p2.returncode != 0:
        return index

    txt = p2.stdout.decode("utf-8", errors="replace")
    blocks = [
        b for b in re.split(r"(?=^Certificate:\s*$)", txt, flags=re.M) if b.startswith("Certificate:")
    ]
    if len(blocks) != len(pems):
        return index

    for i, (block, pem) in enumerate(zip(blocks, pems)):
        info = parse_cert_text_fields(block, source="trust_store", index=i)
        if info.text_subject:
            index.setdefault(info.text_subject, []).append((info, pem))
    return index


def resolve_trust_anchor(
    served_certs: list[CertInfo],
    trust_index: dict[str, list[tuple[CertInfo, str]]],
    openssl_bin: str,
) -> list[CertInfo]:
    """Resolve trust-store root CA(s) referenced by the highest served certificate."""
    if not served_certs:
        return []
    top = served_certs[-1]
    if top.is_self_signed:
        return []

    resolved: list[CertInfo] = []
    # 1. Look up the issuer of the highest served cert (e.g., ISRG Root X1, GlobalSign Root CA, DigiCert Global Root G2)
    candidates = trust_index.get(top.text_issuer, [])
    # 2. If top served cert is a cross-signed root whose own self-signed copy is in the trust store
    #    (e.g., ISRG Root X2 or GTS Root R4), keep the issuer lookup as the complete anchor check.
    for _, pem in candidates:
        full_info = parse_pem_cert(
            pem, openssl_bin, source="trust_store", index=len(served_certs) + len(resolved)
        )
        resolved.append(full_info)
    return resolved


def evaluate_chrome_p256_ca(
    served_certs: list[CertInfo],
    trust_anchors: list[CertInfo],
    *,
    connect_ok: bool,
    verify_ok: bool,
    verify_msg: str,
    connect_error: str | None = None,
) -> Column1Result:
    """
    Pure verdict function for Column 1 (Chrome March 15, 2027 P-256 CA rule).

    Order of checks:
      1. If connection failed or 0 certs served -> unresolved.
      2. If ANY served CA:TRUE cert uses ECDSA P-256 -> affected (leaf CA:FALSE ignored).
      3. If any served cert failed parsing -> unresolved.
      4. If TLS chain verification did not return 0 (ok) -> unresolved.
      5. If top served cert is not self-signed, require resolved & parsed trust anchor(s);
         if any trust anchor is CA:TRUE ECDSA P-256 -> affected; if missing/unparsed -> unresolved.
      6. Otherwise every CA in the verified chain was read and is non-P-256 -> not affected.
    """
    if not connect_ok or not served_certs:
        return Column1Result(
            verdict="unresolved",
            reason=connect_error or "TLS handshake failed or server sent no certificates",
            deciding_cert=None,
            fix_line=None,
        )

    # Check served CA certificates first (CA:FALSE leaf certs are strictly skipped)
    for cert in served_certs:
        if cert.parse_ok and cert.is_p256_ca:
            return Column1Result(
                verdict="affected",
                reason=f"Served CA certificate uses ECDSA P-256 ({cert.ec_oid or cert.ec_curve})",
                deciding_cert={
                    "source": cert.source,
                    "subject": cert.subject,
                    "is_ca": cert.is_ca,
                    "key": cert.key_summary,
                    "sha256": cert.sha256,
                    "not_after": cert.not_after,
                },
                fix_line=GOOGLE_FIX_LINE,
            )

    # Any unreadable cert in served chain blocks a "not affected" verdict
    for cert in served_certs:
        if not cert.parse_ok:
            return Column1Result(
                verdict="unresolved",
                reason=f"Could not fully parse served certificate #{cert.index}: {cert.parse_error}",
                deciding_cert=None,
                fix_line=None,
            )

    # Unverified or incomplete chain cannot be called "not affected"
    if not verify_ok:
        return Column1Result(
            verdict="unresolved",
            reason=f"Certificate chain could not be fully verified ({verify_msg or 'verify error'})",
            deciding_cert=None,
            fix_line=None,
        )

    # If the top served cert is not self-signed, inspect the trust-store anchor(s)
    top = served_certs[-1]
    if not top.is_self_signed:
        if not trust_anchors:
            return Column1Result(
                verdict="unresolved",
                reason=(
                    f"Top served certificate is not self-signed (issuer: {top.issuer}) "
                    "and trust-store root CA could not be resolved for key inspection"
                ),
                deciding_cert=None,
                fix_line=None,
            )
        for anchor in trust_anchors:
            if anchor.parse_ok and anchor.is_p256_ca:
                return Column1Result(
                    verdict="affected",
                    reason=(
                        f"Trust-store root CA uses ECDSA P-256 ({anchor.ec_oid or anchor.ec_curve})"
                    ),
                    deciding_cert={
                        "source": anchor.source,
                        "subject": anchor.subject,
                        "is_ca": anchor.is_ca,
                        "key": anchor.key_summary,
                        "sha256": anchor.sha256,
                        "not_after": anchor.not_after,
                    },
                    fix_line=GOOGLE_FIX_LINE,
                )
        for anchor in trust_anchors:
            if not anchor.parse_ok:
                return Column1Result(
                    verdict="unresolved",
                    reason=f"Could not parse resolved trust-store root CA: {anchor.parse_error}",
                    deciding_cert=None,
                    fix_line=None,
                )

    checked_cas = [c for c in [*served_certs, *trust_anchors] if c.is_ca is True]
    if not checked_cas:
        return Column1Result(
            verdict="unresolved",
            reason="No CA certificate was found in the inspected chain",
            deciding_cert=None,
            fix_line=None,
        )

    first_ca = checked_cas[0]
    ca_desc = ", ".join(f"{c.subject} [{c.key_summary}]" for c in checked_cas)
    leaf = served_certs[0]
    leaf_note = (
        f" (leaf is {leaf.key_summary}, CA:FALSE — not affected by rule)"
        if leaf.is_ca is False and leaf.is_p256
        else ""
    )
    return Column1Result(
        verdict="not affected",
        reason=f"No CA certificate in verified chain uses ECDSA P-256{leaf_note}; checked CAs: {ca_desc}",
        deciding_cert={
            "source": first_ca.source,
            "subject": first_ca.subject,
            "is_ca": first_ca.is_ca,
            "key": first_ca.key_summary,
            "sha256": first_ca.sha256,
            "not_after": first_ca.not_after,
            "all_checked_cas": [
                {
                    "source": c.source,
                    "subject": c.subject,
                    "key": c.key_summary,
                    "sha256": c.sha256,
                }
                for c in checked_cas
            ],
        },
        fix_line=None,
    )


def probe_chain(
    host: str, port: int, openssl_bin: str, timeout: int
) -> tuple[bool, list[str], bool, str, str | None, str, str | None]:
    """
    Column 1 probe: fetch served certificate chain via standard TLS handshake.
    Returns: (connect_ok, pems, verify_ok, verify_msg, protocol, raw_stdout, error_msg)
    """
    cmd = [
        openssl_bin,
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        host,
        "-showcerts",
    ]
    try:
        proc = subprocess.run(
            cmd,
            input="",
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, [], False, "", None, "", f"TLS connect timed out after {timeout}s"
    except OSError as exc:
        return False, [], False, "", None, "", f"Failed to execute OpenSSL: {exc}"

    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    pems = PEM_RE.findall(combined)

    m_ver = re.search(r"Verify return code:\s*(\d+)\s*\(([^)]*)\)", combined)
    verify_ok = bool(m_ver and m_ver.group(1) == "0")
    verify_msg = f"{m_ver.group(1)} ({m_ver.group(2)})" if m_ver else "missing verify return code"

    m_proto = re.search(r"^\s*Protocol\s*:\s*([^\s\n]+)", combined, re.M)
    protocol = m_proto.group(1).strip() if m_proto else None

    connect_ok = bool(pems) and ("CONNECTED(" in combined)
    err: str | None = None
    if not connect_ok:
        err_lines = [
            ln.strip()
            for ln in (proc.stderr or "").splitlines()
            if ln.strip() and not ln.strip().startswith("depth=") and "verify return" not in ln
        ]
        err = "; ".join(err_lines[:3]) or "TLS handshake failed or returned no certificates"

    return connect_ok, pems, verify_ok, verify_msg, protocol, combined, err


def probe_pq_kex(
    host: str,
    port: int,
    openssl_bin: str,
    timeout: int,
    *,
    baseline_protocol: str | None,
) -> Column2Result:
    """
    Column 2 probe (strictly independent of Column 1):
    Attempt TLS 1.3 handshake offering X25519MLKEM768 with classical fallback.
    """
    cmd = [
        openssl_bin,
        "s_client",
        "-tls1_3",
        "-groups",
        PQ_OFFER_GROUPS,
        "-connect",
        f"{host}:{port}",
        "-servername",
        host,
    ]
    try:
        proc = subprocess.run(
            cmd,
            input="",
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return Column2Result(
            verdict="unknown",
            protocol=None,
            negotiated_group=None,
            detail=f"TLS 1.3 PQ probe timed out after {timeout}s",
        )
    except OSError as exc:
        return Column2Result(
            verdict="unknown",
            protocol=None,
            negotiated_group=None,
            detail=f"Failed to execute OpenSSL for PQ probe: {exc}",
        )

    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    m_proto = re.search(r"^\s*Protocol\s*:\s*([^\s\n]+)", combined, re.M)
    protocol = m_proto.group(1).strip() if m_proto else None
    handshake_failed = bool(re.search(r"Cipher\s+is\s+\(NONE\)", combined))

    m_tls13_grp = re.search(r"^\s*Negotiated TLS1\.3 group:\s*([^\s\n]+)", combined, re.M)
    m_temp_key = re.search(r"^\s*Peer Temp Key:\s*([^\n]+)", combined, re.M)

    if protocol == "TLSv1.3" and not handshake_failed:
        if m_tls13_grp:
            grp = m_tls13_grp.group(1).strip()
            if grp.upper() not in {"<NULL>", "NONE"}:
                if grp == PQ_TARGET_GROUP:
                    return Column2Result(
                        verdict="yes",
                        protocol=protocol,
                        negotiated_group=grp,
                        detail=f"Negotiated {grp} in TLSv1.3",
                    )
                return Column2Result(
                    verdict="no",
                    protocol=protocol,
                    negotiated_group=grp,
                    detail=f"Negotiated {grp} instead of {PQ_TARGET_GROUP}",
                )
        if m_temp_key:
            temp_desc = m_temp_key.group(1).strip()
            grp = temp_desc.split(",", 1)[0].strip()
            return Column2Result(
                verdict="no",
                protocol=protocol,
                negotiated_group=grp,
                detail=f"Negotiated classical group ({temp_desc}) in TLSv1.3",
            )
        return Column2Result(
            verdict="unknown",
            protocol=protocol,
            negotiated_group=None,
            detail="TLSv1.3 handshake completed but key-exchange group line was not found",
        )

    # If the server rejected TLS 1.3 specifically while Column 1 confirmed TLS 1.2 or older:
    if baseline_protocol and baseline_protocol in {"TLSv1.2", "TLSv1.1", "TLSv1"}:
        return Column2Result(
            verdict="no",
            protocol=baseline_protocol,
            negotiated_group=None,
            detail=f"Server negotiated {baseline_protocol} (no TLSv1.3 / {PQ_TARGET_GROUP})",
        )

    return Column2Result(
        verdict="unknown",
        protocol=None if handshake_failed else protocol,
        negotiated_group=None,
        detail="TLSv1.3 PQ probe handshake did not complete",
    )


def check_site(
    raw_target: str,
    *,
    openssl_bin: str,
    openssl_version: str,
    trust_index: dict[str, list[tuple[CertInfo, str]]],
    out_dir: Path,
    default_port: int = 443,
    timeout: int = 15,
) -> dict[str, Any]:
    host, port = normalize_target(raw_target, default_port=default_port)
    t0 = time.monotonic()
    now_utc = dt.datetime.now(dt.timezone.utc)
    ts_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_file = now_utc.strftime("%Y%m%dT%H%M%SZ")
    safe_host = re.sub(r"[^A-Za-z0-9._-]", "_", host)

    out_dir.mkdir(parents=True, exist_ok=True)
    chain_path = out_dir / f"{safe_host}_{ts_file}_chain.pem"
    receipt_path = out_dir / f"{safe_host}_{ts_file}.json"

    # Column 1: chain fetch + CA P-256 inspection
    connect_ok, pems, verify_ok, verify_msg, base_proto, _, connect_err = probe_chain(
        host, port, openssl_bin, timeout
    )
    chain_path.write_text(("\n".join(pems) + "\n") if pems else "", encoding="utf-8")

    served_certs = [
        parse_pem_cert(pem, openssl_bin, source="served", index=i)
        for i, pem in enumerate(pems)
    ]
    trust_anchors = resolve_trust_anchor(served_certs, trust_index, openssl_bin)
    col1 = evaluate_chrome_p256_ca(
        served_certs,
        trust_anchors,
        connect_ok=connect_ok,
        verify_ok=verify_ok,
        verify_msg=verify_msg,
        connect_error=connect_err,
    )

    # Column 2: independent TLS 1.3 X25519MLKEM768 probe
    col2 = probe_pq_kex(
        host, port, openssl_bin, timeout, baseline_protocol=base_proto
    )
    elapsed_ms = round((time.monotonic() - t0) * 1000, 1)

    record: dict[str, Any] = {
        "host": host,
        "port": port,
        "checked_at_utc": ts_iso,
        "elapsed_ms": elapsed_ms,
        "openssl_binary": openssl_bin,
        "openssl_version": openssl_version,
        "column1_chrome_2027_03_15": {
            "verdict": col1.verdict,
            "reason": col1.reason,
            "deciding_cert": col1.deciding_cert,
            "fix_line": col1.fix_line,
            "verify_return": verify_msg,
        },
        "column2_pq_tls13_x25519mlkem768": {
            "verdict": col2.verdict,
            "protocol": col2.protocol,
            "negotiated_group": col2.negotiated_group,
            "detail": col2.detail,
        },
        "raw_chain_file": str(chain_path.resolve()),
        "receipt_file": str(receipt_path.resolve()),
        "served_chain": [dataclasses.asdict(c) for c in served_certs],
        "trust_anchors_checked": [dataclasses.asdict(c) for c in trust_anchors],
    }
    receipt_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record


def format_plain(record: dict[str, Any]) -> str:
    c1 = record["column1_chrome_2027_03_15"]
    c2 = record["column2_pq_tls13_x25519mlkem768"]
    dc = c1["deciding_cert"]
    if c1["verdict"] == "affected" and dc:
        cert_line = (
            f"  Deciding cert: {dc['subject']} | {dc['key']} "
            f"(CA:{'TRUE' if dc['is_ca'] else 'FALSE'}, {dc['source']})"
        )
    elif c1["verdict"] == "not affected" and dc:
        cas = dc.get("all_checked_cas") or [dc]
        ca_list = "; ".join(f"{c['subject']} | {c['key']} ({c['source']})" for c in cas)
        leaf = (record.get("served_chain") or [None])[0]
        leaf_note = (
            " [leaf ECDSA P-256 CA:FALSE ignored]"
            if leaf and leaf.get("is_ca") is False and leaf.get("is_p256")
            else ""
        )
        cert_line = f"  Checked CAs (0 P-256): {ca_list}{leaf_note}"
    else:
        cert_line = f"  Reason: {c1['reason']}"

    pq_extra = f" ({c2['negotiated_group']})" if c2["negotiated_group"] else f" ({c2['detail']})"
    lines = [
        f"{record['host']} [{record['checked_at_utc']}]",
        f"  Chrome 2027-03-15 (P-256 CA): {c1['verdict']}",
        cert_line,
        f"  PQ TLS 1.3 (X25519MLKEM768):  {c2['verdict']}{pq_extra}",
        f"  Raw chain: {record['raw_chain_file']}",
    ]
    if c1["verdict"] == "affected" and c1["fix_line"]:
        lines.insert(3, f"  Fix: {c1['fix_line']}")
    return "\n".join(lines)


def load_targets_file(path: Path) -> list[str]:
    """Load one target per line from a text file, ignoring blanks and # comments."""
    if not path.is_file():
        raise FileNotFoundError(f"Targets file not found: {path}")
    targets: list[str] = []
    seen: set[str] = set()
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        key = line.lower()
        if key not in seen:
            seen.add(key)
            targets.append(line)
    return targets


def build_run_summary(
    results: list[dict[str, Any]],
    *,
    elapsed_seconds: float,
    run_at_utc: str,
    summary_file: str,
) -> dict[str, Any]:
    """Compute deterministic per-run telemetry across all checked sites."""
    c1_counts = {"affected": 0, "not affected": 0, "unresolved": 0}
    c2_counts = {"yes": 0, "no": 0, "unknown": 0}
    unresolved_hosts: list[str] = []
    rows: list[dict[str, Any]] = []

    for r in results:
        v1 = r["column1_chrome_2027_03_15"]["verdict"]
        v2 = r["column2_pq_tls13_x25519mlkem768"]["verdict"]
        c1_counts[v1] = c1_counts.get(v1, 0) + 1
        c2_counts[v2] = c2_counts.get(v2, 0) + 1
        if v1 == "unresolved":
            unresolved_hosts.append(r["host"])
        dc = r["column1_chrome_2027_03_15"].get("deciding_cert")
        rows.append(
            {
                "host": r["host"],
                "port": r["port"],
                "checked_at_utc": r["checked_at_utc"],
                "elapsed_ms": r.get("elapsed_ms"),
                "chrome_2027_03_15": v1,
                "deciding_subject": dc["subject"] if dc else None,
                "deciding_key": dc["key"] if dc else None,
                "pq_tls13_x25519mlkem768": v2,
                "pq_group": r["column2_pq_tls13_x25519mlkem768"].get("negotiated_group"),
                "raw_chain_file": r["raw_chain_file"],
                "receipt_file": r["receipt_file"],
            }
        )

    return {
        "run_at_utc": run_at_utc,
        "elapsed_seconds": round(elapsed_seconds, 3),
        "sites_checked": len(results),
        "unresolved_count": c1_counts["unresolved"],
        "unresolved_hosts": unresolved_hosts,
        "column1_counts": c1_counts,
        "column2_counts": c2_counts,
        "llm_calls": 0,
        "summary_file": summary_file,
        "sites": rows,
    }


def format_run_summary(summary: dict[str, Any]) -> str:
    c1 = summary["column1_counts"]
    c2 = summary["column2_counts"]
    lines = [
        f"RUN SUMMARY [{summary['run_at_utc']}]",
        (
            f"  Sites checked: {summary['sites_checked']} | "
            f"Elapsed: {summary['elapsed_seconds']}s | "
            f"Unresolved: {summary['unresolved_count']}"
        ),
        (
            f"  Chrome 2027-03-15: affected={c1['affected']}, "
            f"not_affected={c1['not affected']}, unresolved={c1['unresolved']}"
        ),
        (
            f"  PQ TLS 1.3 (X25519MLKEM768): yes={c2['yes']}, "
            f"no={c2['no']}, unknown={c2['unknown']}"
        ),
        f"  Summary receipt: {summary['summary_file']}",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="LOCK CHECK v0: Chrome March 15, 2027 P-256 CA check + TLS 1.3 ML-KEM probe."
    )
    parser.add_argument("hosts", nargs="*", help="One or more websites (hostname, host:port, or URL).")
    parser.add_argument(
        "--targets-file",
        type=Path,
        default=None,
        help="Optional newline-separated file of target websites (# comments and blank lines ignored).",
    )
    parser.add_argument("--port", type=int, default=443, help="Default TCP port (default: 443).")
    parser.add_argument("--timeout", type=int, default=15, help="Per-probe timeout seconds (default: 15).")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "evidence",
        help="Directory for saved raw PEM chains and JSON receipts.",
    )
    parser.add_argument(
        "--openssl",
        default=os.environ.get("LOCKCHECK_OPENSSL", DEFAULT_OPENSSL),
        help=f"OpenSSL 3.x binary path (default: {DEFAULT_OPENSSL}).",
    )
    parser.add_argument("--json", action="store_true", help="Output JSON instead of plain text.")
    args = parser.parse_args(argv)

    targets: list[str] = []
    if args.targets_file is not None:
        try:
            targets.extend(load_targets_file(args.targets_file))
        except OSError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    for h in args.hosts:
        if h.strip() and h.strip().lower() not in {t.lower() for t in targets}:
            targets.append(h.strip())

    if not targets:
        parser.error("Provide at least one host or --targets-file.")

    try:
        openssl_version, ca_file = verify_openssl_binary(args.openssl)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    run_t0 = time.monotonic()
    run_now = dt.datetime.now(dt.timezone.utc)
    run_iso = run_now.strftime("%Y-%m-%dT%H:%M:%SZ")
    run_stamp = run_now.strftime("%Y%m%dT%H%M%SZ")

    trust_index = load_trust_store_index(args.openssl, ca_file)
    results = []
    for raw_host in targets:
        results.append(
            check_site(
                raw_host,
                openssl_bin=args.openssl,
                openssl_version=openssl_version,
                trust_index=trust_index,
                out_dir=args.out_dir,
                default_port=args.port,
                timeout=args.timeout,
            )
        )

    elapsed_seconds = time.monotonic() - run_t0
    args.out_dir.mkdir(parents=True, exist_ok=True)
    summary_path = (args.out_dir / f"run_summary_{run_stamp}.json").resolve()
    summary = build_run_summary(
        results,
        elapsed_seconds=elapsed_seconds,
        run_at_utc=run_iso,
        summary_file=str(summary_path),
    )
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps({"run_summary": summary, "results": results}, indent=2))
    else:
        print("\n\n".join(format_plain(r) for r in results))
        print("\n" + format_run_summary(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
