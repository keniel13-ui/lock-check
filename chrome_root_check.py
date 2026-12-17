"""Pinned Chrome Root Store path check; no network lookups during verification."""

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile

from lock_check import PEM_RE, parse_pem_cert

CHROMIUM_COMMIT = "68d93a7795a77d0052e8eeebbc86e2cd49c7a7e3"
ASSETS = Path(__file__).resolve().parent / "chrome_root_store"
DIGESTS = {
    "root_store.textproto": "4a9d68df095a0a079bf9636fa9b1a3a736b74bd57f98139d2a56aa484e231934",
    "root_store.certs": "88fdf305210c64f1946e650175017f6f6bfd2df94c275ecb4568dc37dca8dd81",
}
TARGETS = frozenset(("primaworkflows.com", "keniel13-ui.github.io"))
UTC = dt.timezone.utc


def fingerprint(pem):
    der = base64.b64decode("".join(pem.splitlines()[1:-1]), validate=True)
    return hashlib.sha256(der).hexdigest()


def select_anchors(metadata, bundle):
    # Match only top-level trust_anchors. additional_certs contains intermediates
    # and other material that must not terminate this root-only check.
    blocks = re.findall(r"^trust_anchors\s*\{(.*?)^\}", metadata, re.M | re.S)
    certs = {fingerprint(pem): pem for pem in PEM_RE.findall(bundle)}
    anchors = {}
    for block in blocks:
        digests = re.findall(r'(?m)^\s*sha256_hex:\s*"([0-9a-f]{64})"', block)
        if len(digests) != 1 or digests[0] not in certs or digests[0] in anchors:
            raise ValueError("Chrome root metadata does not uniquely match the PEM bundle")
        # Do not silently skip Chrome-specific constraints (e.g. signed
        # certificate timestamps). A path with one is reported as unresolved.
        anchors[digests[0]] = (certs[digests[0]], bool(re.search(r"\bconstraints\s*:", block)))
    if not anchors:
        raise ValueError("No Chrome trust anchors found")
    return anchors


def load_anchors():
    contents = {}
    for name, expected in DIGESTS.items():
        data = (ASSETS / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"Pinned Chromium file checksum mismatch: {name}")
        contents[name] = data.decode("utf-8")
    return select_anchors(contents["root_store.textproto"], contents["root_store.certs"])


def run(openssl, args, *, pem=None, timeout=15):
    return subprocess.run([openssl, *args], input=pem or "", capture_output=True,
                          text=True, timeout=timeout, check=False,
                          env={**os.environ, "LC_ALL": "C"})


def require_openssl3(openssl):
    result = run(openssl, ["version"])
    version = result.stdout.strip() or result.stderr.strip()
    if result.returncode or not version.startswith("OpenSSL 3."):
        raise RuntimeError(f"Refusing non-OpenSSL-3 binary ({openssl}): {version}")


def name(openssl, pem):
    p = run(openssl, ["x509", "-noout", "-subject", "-nameopt", "RFC2253"], pem=pem)
    if p.returncode or not p.stdout.startswith("subject="):
        raise ValueError("Could not identify a certificate subject")
    return p.stdout.split("=", 1)[1].strip()


def verified_path(host, pems, anchors, openssl, now, *, check_time=True):
    leaf = pems[0]
    san = run(openssl, ["x509", "-noout", "-ext", "subjectAltName"], pem=leaf)
    if san.returncode or not re.search(r"(?:^|[\s,])DNS:", san.stdout):
        return [], "The leaf has no readable DNS subject alternative name"
    leaf_id = fingerprint(leaf)
    pool = {fingerprint(pem): pem for pem in pems[1:]}
    pool.pop(leaf_id, None)
    pool.update({key: value[0] for key, value in anchors.items()})
    flags = ["verify", "-trusted", "roots.pem", "-no-CAfile", "-no-CApath",
             "-no-CAstore", "-purpose", "sslserver", "-verify_hostname", host,
             "-show_chain", "-nameopt", "RFC2253"]
    flags += ["-attime", str(int(now.timestamp()))] if check_time else ["-no_check_time"]
    with tempfile.TemporaryDirectory() as d:
        folder = Path(d)
        def put(filename, values):
            p = folder / filename
            p.write_text("\n".join(values) + "\n", encoding="ascii")
            return str(p)
        flags[2] = put("roots.pem", (v[0] for v in anchors.values()))
        intermediates = [pem for key, pem in pool.items() if key not in anchors]
        if intermediates:
            flags += ["-untrusted", put("served.pem", intermediates)]
        result = run(openssl, [*flags, put("leaf.pem", [leaf])])
    if result.returncode:
        errors = re.findall(r"^error \d+ at \d+ depth lookup:.*$", result.stderr, re.M)
        return [], "; ".join(errors) or result.stderr.strip() or "No verified path to a pinned Chrome root"
    rows = re.findall(r"^depth=(\d+):\s*(.+?)( \(untrusted\))?\s*$", result.stdout, re.M)
    if len(rows) < 2 or [int(row[0]) for row in rows] != list(range(len(rows))) or rows[-1][2]:
        return [], "Verification did not identify a complete authority path"
    by_name = {}
    for key, pem in pool.items():
        by_name.setdefault(name(openssl, pem), []).append(key)
    keys = []
    for idx, (_, subject, untrusted) in enumerate(rows[1:], start=1):
        last = idx == len(rows) - 1
        candidates = [key for key in by_name.get(subject, ()) if (key in anchors) == last]
        if len(candidates) != 1 or bool(untrusted) == last:
            return [], "Could not identify each verified authority uniquely"
        keys.append(candidates[0])
    root = keys[-1]
    if anchors[root][1]:
        return [], "The matched Chrome root has additional Chrome constraints not evaluated here"
    return [leaf, *(pool[key] for key in keys)], None


def cert_evidence(openssl, pem, source, i):
    c = parse_pem_cert(pem, openssl, source=source, index=i)
    return {"subject": c.subject, "sha256": fingerprint(pem), "key_type": c.key_type,
            "curve": c.ec_curve or c.ec_oid, "is_p256": c.is_p256,
            "is_ca": c.is_ca, "parsed": c.parse_ok,
            "not_before": c.not_before, "not_after": c.not_after,
            "source": source}


def validity_error(cert, now, label):
    try:
        start, end = (ssl.cert_time_to_seconds(cert[key]) for key in ("not_before", "not_after"))
        if start >= end:
            raise ValueError("Invalid validity interval")
    except (KeyError, TypeError, ValueError, OverflowError):
        return f"{label} validity dates are missing or unreadable"
    if now.timestamp() < start:
        return f"{label} certificate is not yet valid"
    if now.timestamp() >= end:
        return f"{label} certificate has expired"
    return None


def expiry(cert, now):
    if not cert or not cert["not_after"]:
        return {"end_utc": None, "seconds_remaining": None, "under_30_days": None}
    try:
        end = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["not_after"]), UTC)
    except ValueError:
        return {"end_utc": None, "seconds_remaining": None, "under_30_days": None}
    remaining = int((end - now).total_seconds())
    return {"end_utc": end.isoformat().replace("+00:00", "Z"),
            "seconds_remaining": remaining, "under_30_days": remaining < 30 * 86400}


def evaluate(host, pems, anchors, openssl, now):
    # Configuration failures must not masquerade as certificate verdicts.
    require_openssl3(openssl)
    verdict, reason, path = "unresolved", "No leaf certificate received", []
    connection_error = None
    served = []
    try:
        served = [cert_evidence(openssl, pem, "served", i) for i, pem in enumerate(pems)]
        if pems:
            verified, reason = verified_path(host, pems, anchors, openssl, now)
            leaf_error = validity_error(served[0], now, "Leaf")
            expired_leaf_only = (not verified and leaf_error == "Leaf certificate has expired"
                                 and re.findall(r"error (\d+) at (\d+) depth lookup:", reason or "")
                                 == [("10", "0")])
            if expired_leaf_only:
                connection_error = reason
                # C7: prove signatures, hostname, purpose and pinned-root identity
                # despite leaf expiry. Recheck EVERY authority's dates below at
                # the original clock before accepting this limited evidence.
                verified, reason = verified_path(host, pems, anchors, openssl, now, check_time=False)
            sent = {c["sha256"] for c in served}
            path = [cert_evidence(openssl, pem, "served" if fingerprint(pem) in sent
                                  else "pinned_chrome_root", i) for i, pem in enumerate(verified)]
            authority_error = next((error for i, cert in enumerate(path[1:], 1)
                                    if (error := validity_error(cert, now, f"Authority at depth {i}"))), None)
            if path and authority_error:
                reason = authority_error
            elif path and leaf_error and not expired_leaf_only:
                reason = leaf_error
            elif path and all(c["parsed"] and c["is_ca"] for c in path[1:]):
                affected = any(c["is_p256"] for c in path[1:])
                if expired_leaf_only and not affected:
                    # E1: this exception can establish affected, never a clean
                    # verdict for a connection whose leaf has expired.
                    reason = connection_error
                else:
                    verdict = "affected" if affected else "not affected"
                    reason = "P-256 authority on verified path" if affected else "No P-256 authority on verified path"
            elif path:
                reason = "At least one verified authority's key or CA role could not be read"
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        reason = str(exc)
    return {"host": host, "chromium_commit": CHROMIUM_COMMIT,
            "observed_at_utc": now.isoformat().replace("+00:00", "Z"),
            "chrome_164_2027_03_15": {"verdict": verdict, "reason": reason,
                                      "connection_error": connection_error,
                                      "verified_path": path, "served_certificates": served},
            "leaf_expiry": expiry(served[0] if served else None, now)}


def inspect(host, anchors, openssl, timeout):
    if host not in TARGETS:
        raise ValueError("Target is outside this checker’s two-host scope")
    require_openssl3(openssl)
    now = dt.datetime.now(UTC).replace(microsecond=0)
    try:
        result = run(openssl, ["s_client", "-connect", f"{host}:443", "-servername", host,
                               "-showcerts", "-no-CAfile", "-no-CApath", "-no-CAstore"],
                     timeout=timeout)
        pems = PEM_RE.findall(result.stdout)
        collection_error = next((line.strip() for line in result.stderr.splitlines()
                                 if "connect" in line.lower()), None)
    except (OSError, subprocess.TimeoutExpired) as exc:
        pems, collection_error = [], str(exc)
    # s_client collects evidence only. Its default verification message is not
    # used for the verdict; the exact served leaf is verified offline above.
    record = evaluate(host, pems, anchors, openssl, now)
    if not pems and collection_error:
        record["chrome_164_2027_03_15"]["reason"] += ": " + collection_error
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hosts", nargs="+", choices=sorted(TARGETS))
    parser.add_argument("--openssl", default=os.environ.get("LOCKCHECK_OPENSSL", "openssl"))
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args(argv)
    try:
        anchors = load_anchors()
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Cannot read pinned Chrome Root Store: {exc}\n")
    try:
        records = [inspect(host, anchors, args.openssl, args.timeout) for host in args.hosts]
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.exit(2, f"Cannot run Chrome root check: {exc}\n")
    print(json.dumps(records[0] if len(records) == 1 else records, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
