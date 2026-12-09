#!/usr/bin/env python3
"""
LOCK CHECK v0.2.3 — Chrome March 15, 2027 ECDSA P-256 CA checker + TLS 1.3 ML-KEM probe
+ deterministic website platform detector (HTTP headers + DNS CNAME, 0 AI calls).

Rule announcement: https://blog.google/security/keeping-https-connections-safe-in-chrome/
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
  3. Platform column, Owner line & Support message (deterministic, read-only, 0 AI calls):
     - Detects website platform strictly from HTTP response headers and DNS CNAME.
     - Shows platform evidence and certificate evidence on separate lines.
     - Marks custom_domain vs platform_subdomain.
     - No unambiguous evidence = "unknown". Never guesses.
     - Names the platform as responsible ONLY when certificate evidence itself points there;
       otherwise points the owner to their host or website administrator.
     - Prints a copyable support message on "affected" verdicts naming domain, UTC time,
       deciding certificate, and the non-P-256 CA question.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import http.client
import ipaddress
import json
import os
import re
import ssl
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


@dataclasses.dataclass
class PlatformResult:
    platform: str  # Detected platform name or "unknown" (never guessed)
    domain_type: str  # "custom_domain" | "platform_subdomain"
    evidence: list[str]
    cnames: list[str]
    http_status: int | None
    probe_error: str | None = None


PLATFORM_SUBDOMAIN_SUFFIXES: tuple[tuple[str, str], ...] = (
    (".wixsite.com", "Wix"),
    (".squarespace.com", "Squarespace"),
    (".myshopify.com", "Shopify"),
    (".godaddysites.com", "GoDaddy Website Builder"),
    (".wordpress.com", "WordPress.com"),
    (".wpcomstaging.com", "WordPress.com"),
    (".webflow.io", "Webflow"),
    (".square.site", "Square Online"),
    (".multiscreensite.com", "Duda"),
    (".dudaone.com", "Duda"),
    (".dudamobile.com", "Duda"),
    (".weebly.com", "Weebly"),
    (".weeblysite.com", "Weebly"),
)

PLATFORM_EXACT_HOSTS: dict[str, str] = {
    "sites.google.com": "Google Sites",
}

OWNER_LINE_AFFECTED_PREFIX = (
    "The chain we observed would be affected under the announced policy if unchanged."
)
OWNER_LINE_NOT_AFFECTED = "This check found no affected CA certificate in the observed chain."
OWNER_LINE_UNRESOLVED = "We couldn't read your full certificate chain. That is not a pass."
SUPPORT_QUESTION = "Will my certificate be issued from a non-P-256 CA before March 15, 2027?"

PLATFORM_CERT_IDENTIFIERS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    # platform -> (exact/suffix CN domains, exact O= organization prefixes)
    "Wix": (("wix.com", "wixsite.com"), ("wix.com", "wix")),
    "Squarespace": (("squarespace.com",), ("squarespace",)),
    "Shopify": (("myshopify.com", "shopify.com"), ("shopify",)),
    "GoDaddy Website Builder": (("godaddysites.com", "godaddy.com"), ("godaddy", "go daddy")),
    "WordPress.com": (("wordpress.com", "wpcomstaging.com"), ("automattic",)),
    "Webflow": (("webflow.io", "webflow.com"), ("webflow",)),
    "Square Online": (("square.site", "squareup.com"), ("squareup",)),
    "Google Sites": (("google.com", "sites.google.com"), ("google llc",)),
    "Duda": (("multiscreensite.com", "dudaone.com", "dudamobile.com"), ("duda",)),
    "Weebly": (("weebly.com", "weeblysite.com"), ("weebly",)),
}


def _match_suffix(host: str, suffix: str) -> bool:
    """True when host is strictly a subdomain under suffix (e.g. a.wixsite.com, not wixsite.com)."""
    h = host.strip().lower().rstrip(".")
    return h.endswith(suffix) and len(h) > len(suffix)


def classify_domain_type(host: str) -> str:
    """Return 'platform_subdomain' for known platform-hosted subdomains, else 'custom_domain'."""
    h = host.strip().lower().rstrip(".")
    if h in PLATFORM_EXACT_HOSTS:
        return "platform_subdomain"
    for suffix, _ in PLATFORM_SUBDOMAIN_SUFFIXES:
        if _match_suffix(h, suffix):
            return "platform_subdomain"
    return "custom_domain"


def _normalize_headers(
    headers: dict[str, list[str]] | dict[str, str] | list[tuple[str, str]],
) -> dict[str, list[str]]:
    """Normalize HTTP headers to lowercase keys with list[str] values (preserving duplicates)."""
    out: dict[str, list[str]] = {}
    if isinstance(headers, list):
        for k, v in headers:
            out.setdefault(k.strip().lower(), []).append(v.strip())
        return out
    for k, v in headers.items():
        kl = k.strip().lower()
        if isinstance(v, list):
            out.setdefault(kl, []).extend(str(item).strip() for item in v if str(item).strip())
        elif v is not None and str(v).strip():
            out.setdefault(kl, []).append(str(v).strip())
    return out


def detect_platform_from_signals(
    host: str,
    cnames: list[str],
    headers: dict[str, list[str]] | dict[str, str] | list[tuple[str, str]],
) -> tuple[str, list[str]]:
    """
    Deterministically detect website platform strictly from HTTP response headers
    and DNS CNAME records (0 AI calls).

    Returns (platform_name, evidence_list).
    Returns ("unknown", []) whenever there is no unambiguous evidence — never guesses.
    """
    h = host.strip().lower().rstrip(".")
    norm_cnames = [c.strip().lower().rstrip(".") for c in cnames if c and c.strip()]
    hdrs = _normalize_headers(headers)
    has_live_signal = bool(hdrs or norm_cnames)

    def hvals(name: str) -> list[str]:
        return hdrs.get(name.lower(), [])

    matches: dict[str, list[str]] = {}

    def add(platform: str, sig: str) -> None:
        bucket = matches.setdefault(platform, [])
        if sig not in bucket:
            bucket.append(sig)

    # --- 1. Wix ---
    for c in norm_cnames:
        if _match_suffix(c, ".wixdns.net") or _match_suffix(c, ".wixsite.com"):
            add("Wix", f"cname: {c}")
    for val in hvals("x-wix-request-id"):
        add("Wix", f"header: x-wix-request-id={val}")
    if has_live_signal and _match_suffix(h, ".wixsite.com"):
        add("Wix", f"subdomain: {h}")

    # --- 2. Squarespace ---
    for c in norm_cnames:
        if _match_suffix(c, ".squarespace.com"):
            add("Squarespace", f"cname: {c}")
    for val in hvals("server"):
        if val.lower() == "squarespace":
            add("Squarespace", f"header: server={val}")
    if hvals("x-contextid") and any("crumb=" in ck.lower() for ck in hvals("set-cookie")):
        add("Squarespace", f"header: x-contextid={hvals('x-contextid')[0]} + set-cookie crumb=")
    if has_live_signal and _match_suffix(h, ".squarespace.com"):
        add("Squarespace", f"subdomain: {h}")

    # --- 3. Shopify ---
    for c in norm_cnames:
        if _match_suffix(c, ".myshopify.com"):
            add("Shopify", f"cname: {c}")
    for val in hvals("powered-by"):
        if val.lower() == "shopify":
            add("Shopify", f"header: powered-by={val}")
    for key in ("x-shopid", "x-shopify-stage"):
        for val in hvals(key):
            add("Shopify", f"header: {key}={val}")
    if any("_shopify_" in ck.lower() for ck in hvals("set-cookie")):
        add("Shopify", "header: set-cookie contains _shopify_")
    if has_live_signal and _match_suffix(h, ".myshopify.com"):
        add("Shopify", f"subdomain: {h}")

    # --- 4. GoDaddy Website Builder ---
    for c in norm_cnames:
        if _match_suffix(c, ".godaddysites.com"):
            add("GoDaddy Website Builder", f"cname: {c}")
    dps_servers = [v for v in hvals("server") if v.lower().startswith("dps/")]
    has_dps_cookie = any("dps_site_id=" in ck.lower() for ck in hvals("set-cookie"))
    has_godaddy_csp = any("godaddy.com" in csp.lower() for csp in hvals("content-security-policy"))
    if dps_servers and (has_dps_cookie or has_godaddy_csp):
        add("GoDaddy Website Builder", f"header: server={dps_servers[0]}")
        if has_dps_cookie:
            add("GoDaddy Website Builder", "header: set-cookie contains dps_site_id=")
        if has_godaddy_csp:
            add("GoDaddy Website Builder", "header: content-security-policy references godaddy.com")
    elif has_dps_cookie and has_godaddy_csp:
        add("GoDaddy Website Builder", "header: set-cookie contains dps_site_id=")
        add("GoDaddy Website Builder", "header: content-security-policy references godaddy.com")
    if has_live_signal and _match_suffix(h, ".godaddysites.com"):
        add("GoDaddy Website Builder", f"subdomain: {h}")

    # --- 5. WordPress.com ---
    for c in norm_cnames:
        if _match_suffix(c, ".wordpress.com") or _match_suffix(c, ".wpcomstaging.com"):
            add("WordPress.com", f"cname: {c}")
    for val in hvals("host-header"):
        if val.lower() == "wordpress.com":
            add("WordPress.com", f"header: host-header={val}")
    for val in hvals("server-timing"):
        if "a8c-cdn" in val.lower():
            add("WordPress.com", "header: server-timing contains a8c-cdn")
    for val in hvals("x-hacker"):
        if "a8c.com" in val.lower() or "automattic.com" in val.lower():
            add("WordPress.com", "header: x-hacker references a8c.com/automattic.com")
    for val in hvals("x-powered-by"):
        vl = val.lower()
        if "wordpress.com" in vl or "wordpress vip" in vl:
            add("WordPress.com", f"header: x-powered-by={val}")
    for val in hvals("link"):
        if "public-api.wordpress.com" in val.lower():
            add("WordPress.com", "header: link references public-api.wordpress.com")
    if has_live_signal and (_match_suffix(h, ".wordpress.com") or _match_suffix(h, ".wpcomstaging.com")):
        add("WordPress.com", f"subdomain: {h}")

    # --- 6. Webflow ---
    for c in norm_cnames:
        if _match_suffix(c, ".webflow.com") or _match_suffix(c, ".webflow.io"):
            add("Webflow", f"cname: {c}")
    for val in hvals("x-wf-region"):
        add("Webflow", f"header: x-wf-region={val}")
    for hk, hvs in hdrs.items():
        if hk.startswith("x-webflow-") and hvs:
            add("Webflow", f"header: {hk}={hvs[0]}")
    for val in hvals("server"):
        if val.lower() == "webflow":
            add("Webflow", f"header: server={val}")
    if has_live_signal and _match_suffix(h, ".webflow.io"):
        add("Webflow", f"subdomain: {h}")

    # --- 7. Google Sites ---
    has_sites_viewer = any(
        "sites-viewer-frontend" in v.lower() for v in hvals("reporting-endpoints")
    )
    if has_sites_viewer:
        add("Google Sites", "header: reporting-endpoints contains sites-viewer-frontend")
        for c in norm_cnames:
            if c == "ghs.googlehosted.com" or _match_suffix(c, ".googlehosted.com"):
                add("Google Sites", f"cname: {c}")
    elif h == "sites.google.com" and any(v.lower() in {"gse", "esf"} for v in hvals("server")):
        add("Google Sites", f"host: {h}")
        add("Google Sites", f"header: server={hvals('server')[0]}")

    # --- 8. Duda ---
    for c in norm_cnames:
        if (
            _match_suffix(c, ".multiscreensite.com")
            or _match_suffix(c, ".dudaone.com")
            or _match_suffix(c, ".dudamobile.com")
            or c == "alias.duda.co"
        ):
            add("Duda", f"cname: {c}")
    has_d_cache = bool(hvals("d-cache"))
    has_d_geo = bool(hvals("d-geo"))
    has_duda_cdn = any(
        "cdn-website.com" in v.lower()
        for v in (*hvals("link"), *hvals("speculation-rules"))
    )
    if has_d_cache and (has_d_geo or has_duda_cdn):
        add("Duda", f"header: d-cache={hvals('d-cache')[0]}")
        if has_d_geo:
            add("Duda", f"header: d-geo={hvals('d-geo')[0]}")
        if has_duda_cdn:
            add("Duda", "header: link/speculation-rules references cdn-website.com")
    for val in hvals("d-on-d"):
        if val.lower() == "true":
            add("Duda", "header: d-on-d=true")
    for hk, hvs in hdrs.items():
        if hk.startswith("x-duda-") and hvs:
            add("Duda", f"header: {hk}={hvs[0]}")
    if has_live_signal and (
        _match_suffix(h, ".multiscreensite.com")
        or _match_suffix(h, ".dudaone.com")
        or _match_suffix(h, ".dudamobile.com")
    ):
        add("Duda", f"subdomain: {h}")

    # --- 9. Square Online & Weebly (shared *.intern.weebly.net backend) ---
    is_square_sub = _match_suffix(h, ".square.site") or any(
        _match_suffix(c, ".square.site") for c in norm_cnames
    )
    is_weebly_sub = (
        _match_suffix(h, ".weebly.com")
        or _match_suffix(h, ".weeblysite.com")
        or any(
            _match_suffix(c, ".weebly.com") or _match_suffix(c, ".weeblysite.com")
            for c in norm_cnames
        )
    )
    weebly_x_hosts = [
        v for v in hvals("x-host") if _match_suffix(v, ".intern.weebly.net")
    ]
    weebly_prefixed = [
        f"header: {hk}={hvs[0]}" for hk, hvs in hdrs.items() if hk.startswith("x-weebly-") and hvs
    ]
    has_weebly_edge = bool(weebly_x_hosts or weebly_prefixed)

    if is_square_sub and (has_weebly_edge or has_live_signal):
        if _match_suffix(h, ".square.site"):
            add("Square Online", f"subdomain: {h}")
        for c in norm_cnames:
            if _match_suffix(c, ".square.site"):
                add("Square Online", f"cname: {c}")
        for xh in weebly_x_hosts:
            add("Square Online", f"header: x-host={xh}")
        for sig in weebly_prefixed:
            add("Square Online", sig)
    elif is_weebly_sub and (has_weebly_edge or has_live_signal):
        if _match_suffix(h, ".weebly.com") or _match_suffix(h, ".weeblysite.com"):
            add("Weebly", f"subdomain: {h}")
        for c in norm_cnames:
            if _match_suffix(c, ".weebly.com") or _match_suffix(c, ".weeblysite.com"):
                add("Weebly", f"cname: {c}")
        for xh in weebly_x_hosts:
            add("Weebly", f"header: x-host={xh}")
        for sig in weebly_prefixed:
            add("Weebly", sig)
    elif has_weebly_edge:
        # Custom domains on Square Online and Weebly emit the same *.intern.weebly.net
        # x-host header; report the shared backend honestly rather than guessing between them.
        for xh in weebly_x_hosts:
            add("Square Online / Weebly", f"header: x-host={xh}")
        for sig in weebly_prefixed:
            add("Square Online / Weebly", sig)

    if len(matches) == 1:
        plat, ev = next(iter(matches.items()))
        return plat, ev
    # 0 matches -> unknown; >1 distinct platforms -> ambiguous, refuse to guess
    return "unknown", []


def probe_dns_cnames(host: str, timeout: int = 10) -> tuple[list[str], str | None]:
    """Read-only DNS CNAME lookup via dig +short CNAME <host>."""
    try:
        proc = subprocess.run(
            ["dig", "+short", "CNAME", host],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return [], f"DNS CNAME lookup error: {exc}"

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "dig failed").strip().splitlines()
        return [], f"DNS CNAME lookup failed: {err[0] if err else 'unknown error'}"

    cnames: list[str] = []
    for raw_line in (proc.stdout or "").splitlines():
        line = raw_line.strip().rstrip(".")
        if not line or line.startswith(";") or any(ch.isspace() for ch in line):
            continue
        if "." in line:
            cnames.append(line.lower())
    return cnames, None


def probe_http_headers(
    host: str, port: int = 443, timeout: int = 10, *, ca_file: Path | None = None
) -> tuple[int | None, dict[str, list[str]], str | None]:
    """
    Read-only HTTPS response header probe without following redirects or reading body.
    Tries HEAD / first; falls back to GET / (headers only, socket closed immediately) on 405/501.
    """
    ctx = ssl.create_default_context(cafile=str(ca_file) if ca_file is not None else None)
    last_err: str | None = None
    for method in ("HEAD", "GET"):
        conn: http.client.HTTPSConnection | None = None
        try:
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
            conn.request(method, "/", headers={"User-Agent": "lock-check/0.2.3", "Host": host})
            resp = conn.getresponse()
            status = resp.status
            hdrs = _normalize_headers(resp.getheaders())
            if method == "HEAD" and status in {405, 501}:
                continue
            return status, hdrs, None
        except Exception as exc:
            last_err = f"HTTPS {method} header probe failed: {type(exc).__name__}: {exc}"
            return None, {}, last_err
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    return None, {}, last_err


def probe_platform(
    host: str, port: int = 443, timeout: int = 10, *, ca_file: Path | None = None
) -> PlatformResult:
    """Detect website platform from read-only DNS CNAME and HTTPS response headers."""
    domain_type = classify_domain_type(host)
    cnames, dns_err = probe_dns_cnames(host, timeout=min(timeout, 10))
    http_status, headers, http_err = probe_http_headers(
        host, port=port, timeout=min(timeout, 10), ca_file=ca_file
    )
    platform, evidence = detect_platform_from_signals(host, cnames, headers)

    errors = [e for e in (dns_err, http_err) if e]
    return PlatformResult(
        platform=platform,
        domain_type=domain_type,
        evidence=evidence,
        cnames=cnames,
        http_status=http_status,
        probe_error="; ".join(errors) if errors else None,
    )


def cert_evidence_points_to_platform(
    platform: str,
    served_certs: list[CertInfo] | list[dict[str, Any]],
    deciding_cert: dict[str, Any] | None = None,
) -> bool:
    """
    Return True ONLY when the inspected certificate chain itself (leaf/CA subjects)
    contains a direct domain or organization identifier matching the detected platform.
    Custom domains served behind a third-party CA (e.g. GTS WE1 on CN=shop.example.com)
    return False because the site builder is not necessarily who manages the certificate.
    """
    spec = PLATFORM_CERT_IDENTIFIERS.get((platform or "").strip())
    if not spec:
        return False
    domains, orgs = spec

    subjects: list[str] = []
    for cert in served_certs or []:
        subj = cert.subject if isinstance(cert, CertInfo) else str(cert.get("subject") or "")
        if subj:
            subjects.append(subj.lower())
    if deciding_cert and deciding_cert.get("subject"):
        subjects.append(str(deciding_cert["subject"]).lower())

    for subj in subjects:
        # Parse CN= and O= attributes cleanly on comma boundaries
        for cn_match in re.finditer(r"(?:^|,\s*)cn\s*=\s*([^,]+)", subj):
            cn = cn_match.group(1).strip().rstrip(".")
            if cn.startswith("*."):
                cn = cn[2:]
            for dom in domains:
                if cn == dom or cn.endswith("." + dom):
                    return True
        for o_match in re.finditer(r"(?:^|,\s*)o\s*=\s*([^,]+)", subj):
            org_val = o_match.group(1).strip()
            for org in orgs:
                if org_val == org or org_val.startswith(org + " ") or org_val.startswith(org + "."):
                    return True
    return False


def build_owner_line(
    verdict: str,
    platform: str,
    *,
    cert_points_to_platform: bool = False,
) -> str:
    """
    Return the plain-English owner line for the Column 1 verdict.
    Responsibility names the detected platform ONLY when certificate evidence points there;
    otherwise directs the owner to their host or website administrator.
    """
    if verdict == "affected":
        plat = (platform or "").strip()
        if cert_points_to_platform and plat and plat.lower() != "unknown" and "/" not in plat:
            return (
                f"{OWNER_LINE_AFFECTED_PREFIX} Certificate evidence points to {plat}; "
                f"ask {plat} to move your certificate to a non-P-256 issuing CA before March 15, 2027."
            )
        return (
            f"{OWNER_LINE_AFFECTED_PREFIX} Ask your host or website administrator to move "
            "your certificate to a non-P-256 issuing CA before March 15, 2027."
        )
    if verdict == "not affected":
        return OWNER_LINE_NOT_AFFECTED
    return OWNER_LINE_UNRESOLVED


def build_support_message(
    host: str,
    checked_at_utc: str,
    verdict: str,
    deciding_cert: dict[str, Any] | None,
) -> str | None:
    """Return a short copyable provider support message on 'affected' verdicts only."""
    if verdict != "affected" or not deciding_cert:
        return None
    cert_subj = deciding_cert.get("subject") or "unknown CA certificate"
    cert_key = deciding_cert.get("key") or "ECDSA P-256"
    return (
        f"Hello, I checked the TLS certificate chain for {host} at {checked_at_utc} "
        f"and observed the CA certificate {cert_subj} ({cert_key}), which is affected by "
        "Chrome's March 15, 2027 ECDSA P-256 CA distrust policy if unchanged. "
        f"{SUPPORT_QUESTION}"
    )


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


def resolve_ca_file(openssl_bin: str) -> Path | None:
    """
    Resolve the single trust-store CA bundle used consistently for TLS verification,
    trust-anchor inspection, and HTTPS header probes.
    Honors SSL_CERT_FILE when set; otherwise falls back to OPENSSLDIR/cert.pem.
    """
    env_ca = os.environ.get("SSL_CERT_FILE", "").strip()
    if env_ca:
        env_path = Path(env_ca)
        if not env_path.is_file():
            raise RuntimeError(f"SSL_CERT_FILE does not point to an existing file: {env_ca}")
        return env_path

    dir_out = subprocess.run(
        [openssl_bin, "version", "-d"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    m = re.search(r'OPENSSLDIR:\s*"([^"]+)"', dir_out.stdout or "")
    if m:
        candidate = Path(m.group(1)) / "cert.pem"
        if candidate.is_file():
            return candidate
    return None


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

    ca_file = resolve_ca_file(openssl_bin)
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


def parse_verify_status(combined: str) -> tuple[bool, str]:
    """
    Parse OpenSSL s_client verification output fail-closed:
    verification fails if ANY 'verify error:' / 'Verification error:' line appears,
    ANY 'Verify return code:' line is non-zero, or no 'Verify return code:' line is present.
    """
    return_codes = re.findall(r"Verify return code:\s*(\d+)(?:\s*\(([^)]*)\))?", combined)
    nonzero_codes = [(code, (desc or "").strip()) for code, desc in return_codes if code != "0"]
    error_lines = [
        ln.strip()
        for ln in combined.splitlines()
        if re.search(r"verif(?:y|ication)\s+error:", ln, re.I)
    ]

    if nonzero_codes:
        code, desc = nonzero_codes[0]
        return False, f"{code} ({desc})" if desc else code
    if error_lines:
        return False, error_lines[0]
    if not return_codes:
        return False, "missing verify return code"

    code, desc = return_codes[0]
    desc = (desc or "").strip()
    return True, f"{code} ({desc})" if desc else code


def probe_chain(
    host: str,
    port: int,
    openssl_bin: str,
    timeout: int,
    *,
    ca_file: Path | None = None,
) -> tuple[bool, list[str], bool, str, str | None, str, str | None]:
    """
    Column 1 probe: fetch served certificate chain via standard TLS handshake,
    strictly verifying hostname/IP identity and using the same single CA bundle.
    Returns: (connect_ok, pems, verify_ok, verify_msg, protocol, raw_stdout, error_msg)
    """
    active_ca = ca_file if ca_file is not None else resolve_ca_file(openssl_bin)
    cmd = [
        openssl_bin,
        "s_client",
        "-connect",
        f"{host}:{port}",
    ]
    try:
        ipaddress.ip_address(host)
        cmd.extend(["-verify_ip", host])
    except ValueError:
        cmd.extend(["-servername", host, "-verify_hostname", host])
    if active_ca is not None:
        cmd.extend(["-CAfile", str(active_ca), "-no-CApath", "-no-CAstore"])
    cmd.append("-showcerts")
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

    verify_ok, verify_msg = parse_verify_status(combined)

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
    ca_file: Path | None = None,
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

    active_ca = ca_file if ca_file is not None else resolve_ca_file(openssl_bin)

    # Column 1: chain fetch + CA P-256 inspection (strict hostname/IP + consistent CA store)
    connect_ok, pems, verify_ok, verify_msg, base_proto, _, connect_err = probe_chain(
        host, port, openssl_bin, timeout, ca_file=active_ca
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

    # Platform detection: deterministic read-only DNS CNAME + HTTP response headers (0 AI calls)
    plat = probe_platform(host, port=port, timeout=timeout, ca_file=active_ca)
    cert_points_to_plat = cert_evidence_points_to_platform(
        plat.platform, served_certs, col1.deciding_cert
    )
    owner_line = build_owner_line(
        col1.verdict, plat.platform, cert_points_to_platform=cert_points_to_plat
    )
    support_message = build_support_message(
        host, ts_iso, col1.verdict, col1.deciding_cert
    )
    elapsed_ms = round((time.monotonic() - t0) * 1000, 1)

    record: dict[str, Any] = {
        "host": host,
        "port": port,
        "checked_at_utc": ts_iso,
        "elapsed_ms": elapsed_ms,
        "openssl_binary": openssl_bin,
        "openssl_version": openssl_version,
        "platform": dataclasses.asdict(plat),
        "cert_points_to_platform": cert_points_to_plat,
        "owner_line": owner_line,
        "support_message": support_message,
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
    plat = record.get("platform") or {}
    plat_name = plat.get("platform", "unknown")
    domain_type = plat.get("domain_type", classify_domain_type(record["host"]))
    plat_ev = plat.get("evidence") or []
    plat_ev_str = "; ".join(plat_ev) if plat_ev else "none"
    dc = c1["deciding_cert"]
    cert_points = record.get("cert_points_to_platform")
    if cert_points is None:
        cert_points = cert_evidence_points_to_platform(
            plat_name, record.get("served_chain") or [], dc
        )
    owner_line = record.get("owner_line") or build_owner_line(
        c1["verdict"], plat_name, cert_points_to_platform=bool(cert_points)
    )
    support_msg = record.get("support_message")
    if support_msg is None and c1["verdict"] == "affected":
        support_msg = build_support_message(
            record["host"], record["checked_at_utc"], c1["verdict"], dc
        )

    if c1["verdict"] == "affected" and dc:
        cert_line = (
            f"  Certificate evidence: {dc['subject']} | {dc['key']} "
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
        cert_line = f"  Certificate evidence: 0 P-256 CAs checked: {ca_list}{leaf_note}"
    else:
        cert_line = f"  Certificate evidence: incomplete ({c1['reason']})"

    pq_extra = f" ({c2['negotiated_group']})" if c2["negotiated_group"] else f" ({c2['detail']})"
    lines = [
        f"{record['host']} [{record['checked_at_utc']}]",
        f"  Platform: {plat_name} ({domain_type})",
        f"  Platform evidence: {plat_ev_str}",
        f"  Chrome 2027-03-15 (P-256 CA): {c1['verdict']}",
        cert_line,
        f"  Owner: {owner_line}",
    ]
    if c1["verdict"] == "affected" and support_msg:
        lines.append(f"  Support message: {support_msg}")
    if c1["verdict"] == "affected" and c1["fix_line"]:
        lines.append(f"  Fix: {c1['fix_line']}")
    lines.extend(
        [
            f"  PQ TLS 1.3 (X25519MLKEM768):  {c2['verdict']}{pq_extra}",
            f"  Raw chain: {record['raw_chain_file']}",
        ]
    )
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
    platform_counts: dict[str, int] = {}
    unresolved_hosts: list[str] = []
    rows: list[dict[str, Any]] = []

    for r in results:
        v1 = r["column1_chrome_2027_03_15"]["verdict"]
        v2 = r["column2_pq_tls13_x25519mlkem768"]["verdict"]
        plat = r.get("platform") or {}
        plat_name = plat.get("platform", "unknown")
        domain_type = plat.get("domain_type", classify_domain_type(r["host"]))
        plat_evidence = plat.get("evidence") or []
        dc = r["column1_chrome_2027_03_15"].get("deciding_cert")
        cert_points = r.get("cert_points_to_platform")
        if cert_points is None:
            cert_points = cert_evidence_points_to_platform(
                plat_name, r.get("served_chain") or [], dc
            )
        owner_line = r.get("owner_line") or build_owner_line(
            v1, plat_name, cert_points_to_platform=bool(cert_points)
        )
        support_msg = r.get("support_message")
        if support_msg is None and v1 == "affected":
            support_msg = build_support_message(r["host"], r["checked_at_utc"], v1, dc)

        c1_counts[v1] = c1_counts.get(v1, 0) + 1
        c2_counts[v2] = c2_counts.get(v2, 0) + 1
        platform_counts[plat_name] = platform_counts.get(plat_name, 0) + 1
        if v1 == "unresolved":
            unresolved_hosts.append(r["host"])
        rows.append(
            {
                "host": r["host"],
                "port": r["port"],
                "checked_at_utc": r["checked_at_utc"],
                "elapsed_ms": r.get("elapsed_ms"),
                "platform": plat_name,
                "domain_type": domain_type,
                "platform_evidence": plat_evidence,
                "cert_points_to_platform": bool(cert_points),
                "chrome_2027_03_15": v1,
                "owner_line": owner_line,
                "support_message": support_msg,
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
        "platform_counts": platform_counts,
        "llm_calls": 0,
        "summary_file": summary_file,
        "sites": rows,
    }


def format_run_summary(summary: dict[str, Any]) -> str:
    c1 = summary["column1_counts"]
    c2 = summary["column2_counts"]
    pcounts = summary.get("platform_counts") or {}
    plat_str = ", ".join(f"{k}={v}" for k, v in sorted(pcounts.items()))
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
    ]
    if plat_str:
        lines.append(f"  Platforms detected: {plat_str}")
    lines.append(f"  Summary receipt: {summary['summary_file']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "LOCK CHECK v0.2.3: Chrome March 15, 2027 P-256 CA check + TLS 1.3 ML-KEM probe "
            "+ deterministic website platform detector."
        )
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
                ca_file=ca_file,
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
