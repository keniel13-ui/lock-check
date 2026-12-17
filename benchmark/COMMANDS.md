# Reproducing the Lock Check Benchmark

Every fixture, command, and third-party tool run in [`RESULTS.md`](RESULTS.md) can be reproduced locally on `127.0.0.1` with zero external network scans.

## Prerequisites

- **Python 3.10+** (standard library only; zero `pip` packages)
- **OpenSSL 3.5+** (LibreSSL is refused):
  - Intel macOS (Homebrew): `/usr/local/opt/openssl@3/bin/openssl`
  - Apple Silicon macOS (Homebrew): `/opt/homebrew/opt/openssl@3/bin/openssl`
  - Linux: `openssl` on `PATH` (must report `OpenSSL 3.x`)

## 1. Verify the Frozen Answer Key Hash

Before running anything, confirm `KNOWN_ANSWERS.md` matches its frozen Phase 2b SHA-256 digest:

```bash
shasum -a 256 benchmark/KNOWN_ANSWERS.md
# Expected:
# 5be734d0f9005a9b569748b2a18e20aa0c795cfd9ea8ac53e54da3424226f229  benchmark/KNOWN_ANSWERS.md
```

## 2. Rebuild All 9 Neutral-Name Local TLS Fixtures

Generates fresh local keys, the `2` root CAs (`Anchor Alpha`, `Anchor Beta`), `9` intermediates (`Issuer One`–`Issuer Nine`, with `Issuer Eight` valid `2024-01-01`..`2025-01-01`), `8` leaves (`localhost` and `other-site.example.test`), served bundles, and `benchmark_roots.pem`. Automatically runs a zero-label-leak regex audit across every generated `Subject`, `Issuer`, and `SAN` field and fails if any algorithm, curve, expiry, or error word appears.

```bash
python3 benchmark/generate_fixtures.py --out-dir /tmp/lockcheck-bench
```

Optional flags:
- `--openssl /path/to/openssl` (or `LOCKCHECK_OPENSSL=...`) to specify your OpenSSL 3 binary explicitly.

No private keys are committed to this repository; all generated keys stay strictly inside `--out-dir`.

## 3. Run the Local Benchmark Harness

Starts `9` temporary `openssl s_server` listeners on `127.0.0.1:18541–18549`, runs `lock_check.py` plus all `3` OpenSSL one-liners automatically, checks `lock_check.py`'s `9/9` outputs against `KNOWN_ANSWERS.md`, writes JSON evidence under `<fixtures-dir>/results.json`, and terminates every `openssl s_server` process on exit:

```bash
python3 benchmark/run_benchmark.py --fixtures-dir /tmp/lockcheck-bench
```

Optional flags to also rerun the exact third-party tools tested in Phase 2b (clone/install them separately in a temp directory first):

```bash
# Optional: fetch the exact upstream commits tested on 2026-12-08
git clone https://github.com/MFaiqKhan/p256check.git /tmp/bench-tools/p256check
git -C /tmp/bench-tools/p256check checkout 87c6f2a71037acb2479967384810c399b3ffb048

git clone https://github.com/belgianbeer/check-p256-ca.git /tmp/bench-tools/check-p256-ca
git -C /tmp/bench-tools/check-p256-ca checkout e1aa2810d70535e5fc0ef101aa195ea8704a66ce

# Then rerun with all tools enabled:
python3 benchmark/run_benchmark.py \
  --fixtures-dir /tmp/lockcheck-bench \
  --p256check-dir /tmp/bench-tools/p256check \
  --check-p256-ca /tmp/bench-tools/check-p256-ca/check-p256-ca \
  --testssl "$(command -v testssl.sh)"
```

## 4. Exact Per-Tool Commands (Manual Reproduction Against `localhost:<port>`)

With the `9` fixtures generated in `/tmp/lockcheck-bench/chains` and an `openssl s_server` running on `127.0.0.1:<port>` (for example, Case `01` on port `18541`):

```bash
OPENSSL=/usr/local/opt/openssl@3/bin/openssl   # adjust for your platform
CHAINS=/tmp/lockcheck-bench/chains
ROOTS="$CHAINS/benchmark_roots.pem"
TARGET="localhost:18541"

# Start one listener manually (omit -cert_chain for Case 04 incomplete chain):
"$OPENSSL" s_server -accept 127.0.0.1:18541 \
  -cert "$CHAINS/leaf_01.pem" -key "$CHAINS/leaf_01.key" \
  -cert_chain "$CHAINS/chain_01.pem" -www -quiet &
```

### Tool 1: `lock-check` (README mode with `SSL_CERT_FILE`)
```bash
SSL_CERT_FILE="$ROOTS" python3 lock_check.py --openssl "$OPENSSL" --json "$TARGET"
```

### Tool 2: `MFaiqKhan/p256check` v0.3.0 (`87c6f2a`)
```bash
# Mode 1: Documented README default mode (bundled Chrome Root Store)
PYTHONPATH=/tmp/bench-tools/p256check python3 -m p256check --quick --json "$TARGET"

# Mode 2: Custom test store (undocumented env override in p256.py lines 203-211)
# First export benchmark_roots.pem into bench_root_store.json (done automatically by run_benchmark.py)
PYTHONPATH=/tmp/bench-tools/p256check \
  P256CHECK_ROOT_STORE=/tmp/lockcheck-bench/p256check_roots.json \
  P256CHECK_MS_ROOT_STORE=/tmp/lockcheck-bench/p256check_roots.json \
  python3 -m p256check --quick --json "$TARGET"
```

### Tool 3: `belgianbeer/check-p256-ca` (`e1aa281`)
```bash
# README mode with CA_BUNDLE
CA_BUNDLE="$ROOTS" sh /tmp/bench-tools/check-p256-ca/check-p256-ca "$TARGET"

# Default store check on Case 08 (omitted P-256 root -> safely returns CHECK NEEDED, rc=2)
sh /tmp/bench-tools/check-p256-ca/check-p256-ca localhost:18549
```

### Tool 4: OpenSSL One-Liner #1 (`crl2pkcs7 | pkcs7` — Alan West / ChillSSL)
```bash
"$OPENSSL" s_client -connect "$TARGET" -servername localhost -showcerts </dev/null 2>/dev/null \
  | "$OPENSSL" crl2pkcs7 -nocrl -certfile /dev/stdin \
  | "$OPENSSL" pkcs7 -print_certs -text -noout \
  | grep -E "Issuer:|Subject:|Public-Key|ASN1 OID"
```

### Tool 5: OpenSSL One-Liner #2 (`awk + openssl x509` — Antonio Cortes)
```bash
"$OPENSSL" s_client -connect "$TARGET" -servername localhost -showcerts </dev/null 2>/dev/null \
  | awk -v cmd="$OPENSSL x509 -noout -subject -text | grep -E \"subject=|ASN1 OID\"" \
    '/BEGIN CERT/{c=""} {c=c $0 "\n"} /END CERT/{printf "%s", c | cmd; close(cmd)}'
```

### Tool 6: `testssl.sh` v3.2.5 (Documented `-S --add-ca` mode)
```bash
testssl.sh -S --quiet --color 0 --warnings off --nodns min --add-ca "$ROOTS" "$TARGET"
```

### Diagnostic #2b: Naive `s_client -showcerts | openssl x509` (general X.509 guide)
```bash
echo | "$OPENSSL" s_client -connect "$TARGET" -servername localhost -showcerts 2>/dev/null \
  | "$OPENSSL" x509 -noout -text \
  | grep -E "Subject:|Issuer:|Public-Key|ASN1 OID|NIST CURVE"
```
