# LOCK CHECK

Read-only TLS inspection tools and a reproducible local benchmark for **Chrome's planned March 15, 2027 (Chrome 164+) ECDSA P-256 CA distrust rule**. Python 3 standard library only — zero third-party packages, zero LLM calls.

## Two Entry Points

| Tool | Purpose | Trust Store | Outputs |
|---|---|---|---|
| **`lock_check.py`** (v0.2.3) | General-purpose CLI for any domain: checks Chrome's March 15, 2027 P-256 CA rule (Column 1), TLS 1.3 `X25519MLKEM768` post-quantum key exchange (Column 2, strictly separate), deterministic platform detection (HTTP headers + DNS `CNAME`), plain-English owner line, and copyable provider support message. | Single consistent CA bundle honoring `SSL_CERT_FILE` (or OpenSSL default `cert.pem`) | Plain text, `--json`, and timestamped raw PEM + JSON receipts under `evidence/` |
| **`chrome_root_check.py`** | Pinned Chromium Chrome Root Store verifier for the March 15, 2027 rule, keeping leaf expiry separate from authority status and handling expired-leaf P-256 CA chains (C7) without masking clean expired chains (E1). | Isolated vendored Chromium Chrome Root Store snapshot (`chrome_root_store/`, SHA-256 verified at load time) | Structured JSON (`chrome_164_2027_03_15` + `leaf_expiry`) |

---

## Requirements

- **Python 3.10+** (standard library only; no `pip` installs).
- **OpenSSL 3.x** — **OpenSSL 3.5+** with `X25519MLKEM768` support is required for `lock_check.py`; **OpenSSL 3.x** is required for `chrome_root_check.py`. **LibreSSL is refused** by both tools.
  - Intel macOS (Homebrew): `/usr/local/opt/openssl@3/bin/openssl`
  - Apple Silicon macOS (Homebrew): `/opt/homebrew/opt/openssl@3/bin/openssl` (pass `--openssl` or set `LOCKCHECK_OPENSSL`)
  - Linux (OpenSSL 3.5+): pass `--openssl /usr/bin/openssl` (or your OpenSSL 3.5+ binary path)
- **`dig`** (optional, used by `lock_check.py` for DNS `CNAME` lookup; if unavailable, platform detection uses HTTP headers only and reports `unknown` when no unambiguous header evidence exists).

---

## 1. General CLI — `lock_check.py` (v0.2.3)

Checks every CA certificate (`CA:TRUE`) in the verified chain, including a trust-store root omitted from the wire:

1. **Column 1 — Chrome March 15, 2027 (P-256 CA rule):** `affected` / `not affected` / `unresolved`.
   - A P-256 **leaf** (`CA:FALSE`) never triggers `affected`.
   - Verification fails closed if **any** `verify error:` / `Verification error:` line appears or **any** `Verify return code:` line is non-zero (including hostname mismatch `-verify_hostname`). An unverified chain without an already-seen served P-256 CA returns `unresolved`, never `not affected`.
   - On `affected` only, prints Google's operator guidance verbatim and a copyable provider support message naming the domain, UTC timestamp, deciding certificate, and the one question: *"Will my certificate be issued from a non-P-256 CA before March 15, 2027?"*
2. **Column 2 — Post-quantum key exchange (strictly separate):** Independent TLS 1.3 handshake offering `X25519MLKEM768` (`yes` / `no` / `unknown`). Never blended into Column 1.
3. **Platform & Owner Evidence (deterministic, read-only):** HTTP `HEAD` (header-only `GET` fallback on `405`/`501`; no redirects followed, no body scraped) + DNS `CNAME`. Prints `Platform evidence:` and `Certificate evidence:` on separate lines, marks `custom_domain` vs `platform_subdomain`, and names a detected platform as responsible only when certificate evidence itself points there.

### Usage

```bash
# Intel macOS (uses default /usr/local/opt/openssl@3/bin/openssl)
python3 lock_check.py google.com wikipedia.org

# Apple Silicon macOS
python3 lock_check.py --openssl /opt/homebrew/opt/openssl@3/bin/openssl google.com

# Linux (OpenSSL 3.5+)
python3 lock_check.py --openssl /usr/bin/openssl google.com

# Batch file & JSON output
python3 lock_check.py --targets-file sites.txt
python3 lock_check.py --json google.com
```

Sample output:

```text
google.com [2026-12-07T02:19:57Z] -> Chrome 2027-03-15 (P-256 CA): affected | Deciding cert: C=US, O=Google Trust Services, CN=WE2 | ECDSA P-256 (prime256v1) (CA:TRUE, served) | PQ TLS 1.3 (X25519MLKEM768): yes
```

Raw served PEM chains, per-site JSON receipts, and per-run summaries (`run_summary_<utc>.json`) are written under `evidence/` (gitignored).

---

## 2. Pinned Chrome Root Store Checker — `chrome_root_check.py`

Evaluates the March 15, 2027 Chrome 164+ rule strictly against a checked-in, checksum-verified snapshot of Chromium's official Chrome Root Store, separating cryptographic path applicability from leaf expiry.

```bash
# Inspect approved owned targets (exits 2 if OpenSSL is not 3.x or pin digests fail)
python3 chrome_root_check.py --openssl /usr/local/opt/openssl@3/bin/openssl primaworkflows.com keniel13-ui.github.io

# Run unit tests
python3 -m unittest -v test_chrome_root_check.py
```

### How It Works

- **Pinned Chromium Root Store:** Vendored from Chromium commit [`68d93a7795a77d0052e8eeebbc86e2cd49c7a7e3`](https://chromium.googlesource.com/chromium/src/+/68d93a7795a77d0052e8eeebbc86e2cd49c7a7e3/net/data/ssl/chrome_root_store/) (`chrome_root_store/root_store.textproto` and `chrome_root_store/root_store.certs`, with `chrome_root_store/CHROMIUM-LICENSE`). At startup `load_anchors()` verifies both file SHA-256 checksums and loads **only** top-level `trust_anchors` (`95` roots), excluding the `159` `additional_certs` blocks.
- **Isolated Offline Verification:** `s_client` collects raw served PEMs only (`-no-CAfile -no-CApath -no-CAstore`). `evaluate(host, pems, anchors, openssl, now)` (also importable directly for offline/fixture checks with zero network I/O) verifies the chain with `openssl verify -trusted <pinned_roots> -purpose sslserver -verify_hostname <host> -show_chain` and evaluates every authority on the verified path, including omitted roots resolved from the pinned store.
- **Expired Leaf vs. P-256 Authority (C7 vs. E1):**
  - If standard verification fails **solely** with leaf-expiry `error 10 at 0 depth lookup`, the checker retries cryptographic path verification with `-no_check_time` and rechecks **every authority's** validity dates at the original observation clock.
  - Only a proven P-256 authority on that pinned Chrome-root path produces `affected` (preserving the original expiry error in `connection_error`). A clean authority path with an expired, future, or unreadable-date leaf stays `unresolved` (E1).
- **Separate Leaf Expiry:** Reported independently in `leaf_expiry` as UTC `end_utc`, signed `seconds_remaining`, and a strict `under_30_days` boolean (our renewal-planning clock, never combined with Chrome's announced date).
- **Fail-Closed Binary Check:** Refuses LibreSSL and non-OpenSSL-3 binaries before any TLS handshake, exiting with status `2` instead of returning a silent `unresolved` verdict.
- **CLI Scope:** The CLI intentionally restricts live port-443 collection to the two named owned targets (`primaworkflows.com`, `keniel13-ui.github.io`); use `evaluate(...)` directly for offline PEM inspection.

### Limits of `chrome_root_check.py`

This is not a reproduction of Chrome's certificate verifier. It does not fetch missing intermediates via AIA, trust locally installed private roots, or evaluate Chrome-specific root constraints, Certificate Transparency, or revocation. Any path terminating in a Chrome root that carries an extra `constraints` block, or whose OpenSSL `-show_chain` output cannot be mapped uniquely to certificates, is reported as `unresolved`. The vendored root store is a dated pin, not a guarantee of what Chrome will ship on March 15, 2027.

---

## 3. Reproducible Benchmark, Frozen Answer Key & Per-Tool Tables

Companion benchmark for [*"The Web Is Changing Its Locks. Who Gets Left Outside?"*](https://dev.to/kenielzep97/the-web-is-changing-its-locks-who-gets-left-outside-2f79).

- **Frozen Answer Key (SHA-256 `5be734d0f9005a9b569748b2a18e20aa0c795cfd9ea8ac53e54da3424226f229`):** [`benchmark/KNOWN_ANSWERS.md`](benchmark/KNOWN_ANSWERS.md) — frozen before generating any keys or running any tool. All `9` local test chains use strictly neutral certificate names (`Anchor Alpha`, `Anchor Beta`, `Issuer One`–`Issuer Nine`, `localhost`, `other-site.example.test`) so no tool can pass by reading labels.
- **Full Per-Tool Tables (Questions A and B scored separately):** [`benchmark/RESULTS.md`](benchmark/RESULTS.md).
- **Exact Manual & Scripted Commands (all 6 tools + 1 diagnostic):** [`benchmark/COMMANDS.md`](benchmark/COMMANDS.md).

### Summary (`9` Neutral-Name Localhost Chains)

| Tool | (A) March 15 Rule (`9` cases) | (B) Broken Today (`3` broken / `6` valid) |
|---|---|---|
| [`p256check`](https://github.com/MFaiqKhan/p256check) v0.3.0 (`87c6f2a`) | `9 of 9` with undocumented test trust store (`P256CHECK_ROOT_STORE`); exits `0` as `no-chrome-root` on incomplete & expired chains. Default mode returns `no-chrome-root` on all `9/9` (local test roots cannot be in Chrome's store; still notes expired intermediate). | `7 of 9`: noted expired intermediate (`rc=0`); missed wrong hostname and gave no incomplete-chain diagnosis |
| **`lock-check`** (`7b7b474` / `50744cc` / `759be20`) | `8 of 9` + `1` deliberate fail-closed `unresolved` on wrong-hostname (`07`), where pure March 15 answer is `not affected` (stricter than rule, not a Q(A) win) | `9 of 9` (verify codes `21`, `10`, `62`) |
| [`check-p256-ca`](https://github.com/belgianbeer/check-p256-ca) (`e1aa281`) | `7 of 9`: false `OK` on incomplete chain (`04`) and expired intermediate (`06`) | `6 of 9` (`0 of 3` broken caught) |
| Guide one-liners ([Alan West](https://dev.to/alanwest/chrome-p-256-certificate-distrust-how-to-check-your-chain-googles-fails-too-160g)/[ChillSSL](https://www.chillssl.com/blog/chrome-p256-ca-change-march-2027/) & [Antonio Cortes](https://antoniocortes.com/en/chrome-p256-certificates/)) | `4 of 9` as copied (`6 of 9` leaf skipped): print leaf P-256 curve with no `CA:` flag, suppress errors via `2>/dev/null`, and miss omitted trust-store roots | `6 of 9` (`0 of 3` broken caught) |
| [`testssl.sh`](https://testssl.sh) v3.2.5 (`-S --add-ca`) | Reported `0 of 3` affected CA keys (chain-of-trust rejections on `04`/`06` only; does not inspect CA public keys) | `9 of 9` (`3 of 3` broken caught) |

### Reproduce Locally in Two Commands

```bash
# 1. Verify frozen answer key hash
shasum -a 256 benchmark/KNOWN_ANSWERS.md

# 2. Generate the 9 neutral-name local TLS fixtures (zero private keys committed to git)
python3 benchmark/generate_fixtures.py --out-dir /tmp/lockcheck-bench

# 3. Serve locally on 127.0.0.1:18541-18549 and run lock_check.py + all 3 OpenSSL one-liners
python3 benchmark/run_benchmark.py --fixtures-dir /tmp/lockcheck-bench
```

See [`benchmark/COMMANDS.md`](benchmark/COMMANDS.md) for optional flags to also rerun `p256check`, `check-p256-ca`, and `testssl.sh` against the exact same generated fixtures.

---

## 4. Running All Unit Tests

```bash
python3 -m unittest discover -v -p 'test_*.py'
```

Runs both `test_lock_check.py` (parser, rule order, owner/support output, and all `9` localhost benchmark regressions) and `test_chrome_root_check.py` (pinned Chromium manifest/anchor selection, C7 expired-leaf P-256 CA, E1 expired-leaf clean CA, LibreSSL exit-2 refusal, and live scope boundaries).

---

## Repository Layout

```text
lock-check/
├── lock_check.py               # General CLI (v0.2.3): P-256 CA, PQ TLS 1.3, platform & owner line
├── chrome_root_check.py        # Pinned Chrome Root Store checker (Chromium commit 68d93a77...)
├── chrome_root_store/          # Vendored Chromium root_store.textproto, root_store.certs, license
├── test_lock_check.py          # Unit + localhost benchmark regression tests for lock_check.py
├── test_chrome_root_check.py   # Unit tests for chrome_root_check.py
├── benchmark/
│   ├── KNOWN_ANSWERS.md        # Frozen Phase 2b answer key (SHA-256 5be734d0...)
│   ├── RESULTS.md              # Full Q(A) and Q(B) per-tool tables matching the published post
│   ├── COMMANDS.md             # Exact manual and scripted reproduction commands for every tool
│   ├── generate_fixtures.py    # Portable generator for the 9 neutral-name local TLS chains
│   └── run_benchmark.py        # Portable localhost benchmark runner & verifier
├── LICENSE                     # MIT License
└── README.md
```

---

## Primary Sources

- Chrome Root Program announcement (CCADB public list, Dec 3, 2026): `https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o`
- Chrome Security Team blog (Dec 3, 2026, updated Dec 11, 2026): `https://blog.google/security/keeping-https-connections-safe-in-chrome/`

## Scope & Privacy Boundaries

- **Point-in-time read-only inspection:** A hosting platform can serve different certificates across customers, custom domains vs. platform subdomains, or CDN edges. Checking a site establishes the chain observed from the client machine at that UTC timestamp; it is not a blanket platform-wide guarantee or a full security audit.
- **Anonymous study cohort:** No business names or hostnames from the New Hampshire local-business monitoring study appear in this repository. Business list source used in the published study: © OpenStreetMap contributors, ODbL 1.0.

## License

MIT License — see [LICENSE](LICENSE). Vendored Chromium Chrome Root Store files carry their upstream BSD-style license in [chrome_root_store/CHROMIUM-LICENSE](chrome_root_store/CHROMIUM-LICENSE).
