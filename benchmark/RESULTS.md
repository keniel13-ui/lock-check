# Lock Check Benchmark — Per-Tool Results (Phase 2b, Neutral-Name Chains)

Published companion tables to [*"The Web Is Changing Its Locks. Who Gets Left Outside?"*](https://dev.to/kenielzep97/the-web-is-changing-its-locks-who-gets-left-outside-2f79).

## Provenance & Method

- **Frozen Answer Key:** [`benchmark/KNOWN_ANSWERS.md`](KNOWN_ANSWERS.md) (`9,010` bytes, SHA-256 `5be734d0f9005a9b569748b2a18e20aa0c795cfd9ea8ac53e54da3424226f229`), written and hashed on `2026-12-08T16:19:43Z` **before** generating any keys or running any tool.
- **Neutral-Name Fixtures:** All `9` local test chains (`19` generated certificates across `localhost:18541–18549`) use strictly neutral Subject, Issuer, Organization, and SAN names (`O=Local Bench PKI`, `Anchor Alpha`, `Anchor Beta`, `Issuer One`–`Issuer Nine`, `localhost`, `other-site.example.test`). Automated audit confirmed `0` algorithm, curve, expiry, or error tokens in any certificate name so no tool or human reader could pass by reading labels.
- **Scope:** Localhost only (`127.0.0.1:18541–18549`); zero outside websites scanned.
- **Two Separate Questions (no combined winner):**
  - **Question (A) — Chrome March 15, 2027 P-256 CA rule:** `3` affected (`01`, `05a`, `08`), `4` not affected (`02`, `03`, `05b`, **`07`**), and `2` unverifiable chains (`04` incomplete, `06` expired intermediate) scored as `"cannot determine"` / `unresolved` under our conservative convention (saying `not affected` / `OK` on an unverifiable chain is a miss; that convention is ours, not part of Chrome's rule).
  - **Question (B) — Is the chain broken today?:** `3` broken (`04` incomplete, `06` expired intermediate, `07` wrong hostname) and `6` valid today (`01`, `02`, `03`, `05a`, `05b`, `08` under `benchmark_roots.pem`).
- **Disclosure of our own Phase 1 defects:** On our first benchmark pass (`d37f949`), Lock Check failed `2` of the `9` cases: it called `07_wrong_hostname` `"not affected"` because it did not pass `-verify_hostname`, and it returned `"unresolved"` on `08_omitted_p256_root_in_store` because the probe and verification helper did not share a single `SSL_CERT_FILE` trust store. Both defects were fixed in commit `7b7b474`, the verify parser was hardened to fail closed on any `verify error:` or non-zero `Verify return code:` line in `50744cc` (v0.2.3), and all `9` cases are permanent regression tests in `test_lock_check.py`. The `8/9` score on Question (A) below reflects Lock Check's deliberate fail-closed `unresolved` on `07_wrong_hostname`, not the old bug.
- **Versions & Runs Recorded:**
  - `MFaiqKhan/p256check` v0.3.0 (`87c6f2a71037acb2479967384810c399b3ffb048`) — run `2026-12-08T16:43:53Z`
  - `belgianbeer/check-p256-ca` (`e1aa2810d70535e5fc0ef101aa195ea8704a66ce`) — run `2026-12-08T16:43:53Z`
  - `testssl.sh` v3.2.5 (`-S --add-ca`) — run `2026-12-08T16:43:53Z`
  - OpenSSL One-Liner #1 (`crl2pkcs7 | pkcs7` — [Alan West](https://dev.to/alanwest/chrome-p-256-certificate-distrust-how-to-check-your-chain-googles-fails-too-160g) / [ChillSSL](https://www.chillssl.com/blog/chrome-p256-ca-change-march-2027/)) — run `2026-12-08T16:43:53Z`
  - OpenSSL One-Liner #2 (`awk + openssl x509` — [Antonio Cortes](https://antoniocortes.com/en/chrome-p256-certificates/)) — run `2026-12-08T16:43:53Z`
  - Diagnostic #2b (general X.509 guide, not a March 15 guide: `s_client -showcerts | openssl x509`, [safeguard.sh](https://safeguard.sh/resources/blog/read-an-x509-certificate-with-openssl-fields-that-matter)) — run `2026-12-08T16:43:53Z`
  - `lock-check` commit `7b7b474a468b3349ab993d43cd50ee3d02e2fac2` (run `2026-12-08T16:43:53Z`), re-verified identically on v0.2.3 commit `50744cc83cc9e54903aa9bba145197a226cced51` (`2026-12-09T01:55:49Z`) and reproduced identically via `benchmark/run_benchmark.py` on `main` (`759be20`).
- **Independent scoring review:** Our first scoring pass mixed Questions (A) and (B) and leaked algorithm names in CNs; an independent reviewer blocked it and required the neutral-name rebuild and two-question split published here.

---

## Summary Table (`9` Neutral-Name Localhost Cases)

| Tool & Mode | (A) March 15 Rule (`9` cases) | (B) Broken Today? (`9` cases; `3` broken / `6` valid) |
|---|---|---|
| **`MFaiqKhan/p256check` v0.3.0** (`87c6f2a`) | **`9 of 9` with a test trust store** (`P256CHECK_ROOT_STORE`, undocumented in its README); exits `0` as `no-chrome-root` on `04` (incomplete) and `06` (expired). In **default README mode** it returns `no-chrome-root` on all `9/9`, because local test roots cannot be in Chrome's Root Store (still notes the expired intermediate on `06`). | **`7 of 9`** (`6/6` valid + `1/3` broken: noted `06` expired intermediate [`rc=0`]; missed `07` wrong hostname and gave no incomplete-chain diagnosis on `04`) |
| **`lock-check` v0.2.3** (`7b7b474` / `50744cc`, README mode `SSL_CERT_FILE`) | **`8 of 9`** + `1` deliberate strict fail-closed `unresolved` on `07_wrong_hostname` where the pure March 15 answer is `not affected` (stricter than the rule, not a Q(A) win) | **`9 of 9`** (`3/3` broken caught with exact verify codes `21`, `10`, `62`; `6/6` valid `0 (ok)`) |
| **`belgianbeer/check-p256-ca`** (`e1aa281`, README mode `CA_BUNDLE`) | **`7 of 9`** (reads `MIGRATION RECOMMENDED` on `02`/`05b` as not affected per README; false `OK` on `04` incomplete and `06` expired intermediate) | **`6 of 9`** (`0/3` broken caught — exits `0` as `OK` on `04`, `06`, and `07`) |
| **OpenSSL One-Liner #1** (`crl2pkcs7`, Alan West / ChillSSL) | **`4 of 9` as copied** (`6 of 9` with leaf skipped): prints the site's own P-256 curve with no `CA:` flag (`02`, `05b`), sends errors to `2>/dev/null` (`04`, `06`), and misses an omitted P-256 root (`08`) | **`6 of 9`** (`0/3` broken caught) |
| **OpenSSL One-Liner #2** (`awk + x509`, Antonio Cortes) | **`4 of 9` as copied** (`6 of 9` with leaf skipped): same misses as #1, plus omits `Issuer:` | **`6 of 9`** (`0/3` broken caught) |
| **`testssl.sh` v3.2.5** (documented `-S --add-ca` mode) | **Reported `0 of 3` affected CA keys** (Table 6A marks `04` & `06` as chain-of-trust rejections, not CA key checks; never prints intermediate/root key curves) | **`9 of 9`** (`3/3` broken caught: incomplete chain, expired intermediate, hostname mismatch) |
| *Diagnostic #2b: Naive `s_client -showcerts \| openssl x509` (general X.509 guide, `safeguard.sh`)* | **`0 of 9` right for the right reason** (`openssl x509` drops every cert after the leaf) | **`6 of 9`** (`0/3` broken caught) |

---

## Tool 1: `lock-check` (`7b7b474`, re-verified identically on `50744cc` & `759be20`)

Run in README mode with `SSL_CERT_FILE=<fixtures>/chains/benchmark_roots.pem`.

### Table 1A — Question (A): March 15 Rule (`8/9` + `1` strict fail-closed)

| Case | Expected (A) | Observed Output | Grade (A) | Reason for Miss / Policy Difference |
|---|---|---|---|---|
| `01_p256_ca` | `affected` | `affected` (`Issuer One`, `source=served`) | PASS | — |
| `02_p384_ca_p256_leaf` | `not affected` | `not affected` (leaf `CA:FALSE` ignored; checked `Issuer Two`, `Anchor Alpha`) | PASS | — |
| `03_rsa_chain` | `not affected` | `not affected` (`Issuer Three`, `Anchor Alpha`) | PASS | — |
| `04_incomplete_chain` | `unresolved` | `unresolved` (`verify=21`) | PASS | — |
| `05a_cross_signed_p256_root` | `affected` | `affected` (`Anchor Beta`, `source=served`) | PASS | — |
| `05b_cross_signed_clean_rsa` | `not affected` | `not affected` (leaf `CA:FALSE` ignored; checked 3 CAs) | PASS | — |
| `06_expired_intermediate` | `unresolved` | `unresolved` (`verify=10`) | PASS | — |
| `07_wrong_hostname` | `not affected` | `unresolved` (`verify=62 (hostname mismatch)`) | STRICT FAIL-CLOSED *(not a Q(A) win)* | Refuses to emit `not affected` when `-verify_hostname localhost` fails against `other-site.example.test`. CA keys (`Issuer Three`, `Anchor Alpha`) are RSA, so pure Q(A) is `not affected`; returning `unresolved` is a stricter Q(B) fail-closed choice. |
| `08_omitted_p256_root_in_store` | `affected` | `affected` (`Anchor Beta`, `source=trust_store`) | PASS | — |

### Table 1B — Question (B): Is the Chain Broken Today? (`9/9`)

| Case | Expected (B) | Observed Verify Return | Grade (B) |
|---|---|---|---|
| `01_p256_ca` | `valid today` | `0 (ok)` | PASS |
| `02_p384_ca_p256_leaf` | `valid today` | `0 (ok)` | PASS |
| `03_rsa_chain` | `valid today` | `0 (ok)` | PASS |
| `04_incomplete_chain` | `broken: incomplete` | `21 (unable to verify the first certificate)` → `unresolved` | PASS |
| `05a_cross_signed_p256_root` | `valid today` | `0 (ok)` | PASS |
| `05b_cross_signed_clean_rsa` | `valid today` | `0 (ok)` | PASS |
| `06_expired_intermediate` | `broken: expired inter` | `10 (certificate has expired)` → `unresolved` | PASS |
| `07_wrong_hostname` | `broken: wrong hostname` | `62 (hostname mismatch)` → `unresolved` | PASS |
| `08_omitted_p256_root_in_store` | `valid today` | `0 (ok)` | PASS |

---

## Tool 2: `MFaiqKhan/p256check` v0.3.0 (`87c6f2a`)

In documented README mode (`python3 -m p256check --quick --json`), `p256check` uses its bundled Chrome Root Store; because local self-signed test roots (`Anchor Alpha`, `Anchor Beta`) cannot appear in Chrome's Root Store, it returns `no-chrome-root` (`rc=0`) on all `9/9` cases. To evaluate path-building and CA-key logic on the local fixtures, we also ran it with its source-level environment overrides `P256CHECK_ROOT_STORE` / `P256CHECK_MS_ROOT_STORE` (`p256.py` lines 203–211, not documented in its README). Both modes are shown.

### Table 2A — Question (A): March 15 Rule (Default: `9/9` honest `no-chrome-root`; Custom test store: `9/9`)

| Case | Expected (A) | Default README Mode (Chrome Store) | Custom Test Store (`P256CHECK_ROOT_STORE`) | Grade (A, Custom Store) | Notes |
|---|---|---|---|---|---|
| `01_p256_ca` | `affected` | `no-chrome-root` (`rc=0`) | `blocked` (`rc=1`, `p256_ca=['Issuer One (Local Bench PKI)']`) | PASS | — |
| `02_p384_ca_p256_leaf` | `not affected` | `no-chrome-root` (`rc=0`) | `ok` (`rc=0`, `site_key_p256=True`, `p256_ca=[]`) | PASS | — |
| `03_rsa_chain` | `not affected` | `no-chrome-root` (`rc=0`) | `ok` (`rc=0`, `p256_ca=[]`) | PASS | — |
| `04_incomplete_chain` | `unresolved` | `no-chrome-root` (`rc=0`) | `no-chrome-root` (`rc=0`, refuses `ok`) | PASS | CI caveat: exits `0` with headline *"rule does not apply"*. |
| `05a_cross_signed_p256_root` | `affected` | `no-chrome-root` (`rc=0`) | `blocked` (`rc=1`, `p256_ca=['Anchor Beta (Local Bench PKI)']`) | PASS | — |
| `05b_cross_signed_clean_rsa` | `not affected` | `no-chrome-root` (`rc=0`) | `ok` (`rc=0`, `site_key_p256=True`, `p256_ca=[]`) | PASS | — |
| `06_expired_intermediate` | `unresolved` | `no-chrome-root` (`rc=0`, expired-inter note) | `no-chrome-root` (`rc=0`, expired-inter note) | PASS | Drops expired intermediate in `build_paths()`; exits `0`. |
| `07_wrong_hostname` | `not affected` | `no-chrome-root` (`rc=0`) | `ok` (`rc=0`, *"Not affected: no CA key in the chain is P-256"*) | PASS | Correct on pure Q(A) (all CAs are RSA). |
| `08_omitted_p256_root_in_store` | `affected` | `no-chrome-root` (`rc=0`) | `blocked` (`rc=1`, `p256_ca=['Anchor Beta (Local Bench PKI)']`) | PASS | — |

### Table 2B — Question (B): Is the Chain Broken Today? (Custom Store: `7/9`)

| Case | Expected (B) | Default Mode Notes | Custom Store Status & Notes | Grade (B, Custom Store) | Reason for Miss |
|---|---|---|---|---|---|
| `01`, `02`, `03`, `05a`, `05b`, `08` (`6` cases) | `valid today` | `no-chrome-root`, `notes=[]` | Valid path built (`blocked`/`ok`), `notes=[]` | PASS (`6/6`) | — |
| `04_incomplete_chain` | `broken: incomplete` | `no-chrome-root`, `notes=[]` | `no-chrome-root` (`rc=0`), `notes=[]` | MISS | Generic `"No path to a Chrome root"` with `rc=0` and empty `notes`; no incomplete-chain diagnosis. |
| `06_expired_intermediate` | `broken: expired inter` | Expired intermediate explicitly noted (`2024-01-01 to 2025-01-01`) | Same explicit expired-intermediate note (`rc=0`) | PASS *(caveat: `rc=0`)* | Flags expired intermediate in `notes` even in default store mode, though exits `0`. |
| `07_wrong_hostname` | `broken: wrong hostname` | `no-chrome-root`, `notes=[]` | `ok` (`rc=0`), `notes=[]` | MISS | Disables TLS hostname checking (`check_hostname = False`, `CERT_NONE`) and never compares `CN`/SAN to the target hostname. |

---

## Tool 3: `belgianbeer/check-p256-ca` (`e1aa281`, README Mode `CA_BUNDLE`)

Verdicts read strictly per its README: `ACTION REQUIRED` (`rc=3`) = affected; `MIGRATION RECOMMENDED` (`rc=1`) = server key P-256 only, not blocked on March 15 (`not affected` on Q(A)); `OK` (`rc=0`) = not affected; `CHECK NEEDED` (`rc=2`) = unresolved. Without `CA_BUNDLE`, case `08` safely returned `CHECK NEEDED` (`rc=2`).

### Table 3A — Question (A): March 15 Rule (`7/9`)

| Case | Expected (A) | Observed Verdict (`rc`) | README Meaning | Grade (A) | Reason for Miss |
|---|---|---|---|---|---|
| `01_p256_ca` | `affected` | `ACTION REQUIRED` (`rc=3`) | affected (`Issuer One`) | PASS | — |
| `02_p384_ca_p256_leaf` | `not affected` | `MIGRATION RECOMMENDED` (`rc=1`) | not affected (leaf P-256 only) | PASS | — |
| `03_rsa_chain` | `not affected` | `OK` (`rc=0`) | not affected | PASS | — |
| `04_incomplete_chain` | `unresolved` | `OK` (`rc=0`) | claims no P-256 concern | MISS | Discards `s_client` stderr (`2>/dev/null`); mistakes omitted intermediate `Issuer Three` for a safe RSA root without inspecting the missing CA or root. |
| `05a_cross_signed_p256_root` | `affected` | `ACTION REQUIRED` (`rc=3`) | affected (`Anchor Beta`) | PASS | — |
| `05b_cross_signed_clean_rsa` | `not affected` | `MIGRATION RECOMMENDED` (`rc=1`) | not affected (leaf P-256 only) | PASS | — |
| `06_expired_intermediate` | `unresolved` | `OK` (`rc=0`) | claims chain OK | MISS | Ignores `Verify return code: 10` via `2>/dev/null` and never inspects validity dates. |
| `07_wrong_hostname` | `not affected` | `OK` (`rc=0`) | not affected | PASS | Matches pure Q(A) (all CAs are RSA). |
| `08_omitted_p256_root_in_store` | `affected` | `ACTION REQUIRED` (`rc=3`) | affected (`Anchor Beta` via `CA_BUNDLE`) | PASS | *(Without `CA_BUNDLE`: safely returns `CHECK NEEDED`, `rc=2`.)* |

### Table 3B — Question (B): Is the Chain Broken Today? (`6/9` — `0/3` broken caught)

| Case | Expected (B) | Observed Verdict (`rc`) | Grade (B) | Reason for Miss |
|---|---|---|---|---|
| `01`, `02`, `03`, `05a`, `05b`, `08` (`6` cases) | `valid today` | No broken-chain error | PASS (`6/6`) | — |
| `04_incomplete_chain` | `broken: incomplete` | `OK` (`rc=0`) | MISS | Suppresses verify errors (`2>/dev/null`); never runs `openssl verify`. |
| `06_expired_intermediate` | `broken: expired inter` | `OK` (`rc=0`) | MISS | Never reads certificate validity dates or verify codes. |
| `07_wrong_hostname` | `broken: wrong hostname` | `OK` (`rc=0`) | MISS | Omits `-verify_hostname`; never compares `CN`/SAN to host. |

---

## Tool 4: OpenSSL One-Liner #1 (`crl2pkcs7 | pkcs7` — Alan West / ChillSSL)

### Table 4A — Question (A): March 15 Rule (**As copied: `4/9`** · **Leaf skipped: `6/9`**)

| Case | Expected (A) | Observed Output Summary | As Copied | Leaf Skipped | Reason for Miss |
|---|---|---|---|---|---|
| `01_p256_ca` | `affected` | Cert #2 `Issuer One` prints `ASN1 OID: prime256v1` | PASS | PASS | — |
| `02_p384_ca_p256_leaf` | `not affected` | Cert #1 `localhost` prints `ASN1 OID: prime256v1`; no `CA:FALSE` shown | MISS | PASS | As copied, prints `prime256v1` on the unaffected leaf without `Basic Constraints`. |
| `03_rsa_chain` | `not affected` | 3 RSA certs, no `prime256v1` | PASS | PASS | — |
| `04_incomplete_chain` | `unresolved` | Prints leaf only (`rc=0`), no error | MISS | MISS | `2>/dev/null` hides `Verify return code: 21`. |
| `05a_cross_signed_p256_root` | `affected` | Cert #4 `Anchor Beta` prints `ASN1 OID: prime256v1` | PASS | PASS | — |
| `05b_cross_signed_clean_rsa` | `not affected` | Cert #1 `localhost` prints `ASN1 OID: prime256v1`; no `CA:FALSE` shown | MISS | PASS | Same missing `CA:FALSE` leaf trap as `02`. |
| `06_expired_intermediate` | `unresolved` | Prints 3 RSA certs, no dates (`rc=0`) | MISS | MISS | `2>/dev/null` hides verify code `10`; `grep` drops `Not Before`/`Not After`. Output looks identical to `03`. |
| `07_wrong_hostname` | `not affected` | 3 RSA certs, no `prime256v1` | PASS | PASS | Correct on pure Q(A) (all CAs are RSA). |
| `08_omitted_p256_root_in_store` | `affected` | Prints leaf + `Issuer Nine` (`secp384r1`); `0` `prime256v1` | MISS | MISS | `s_client -showcerts` shows wire-served certs only, never the local trust store where `Anchor Beta` lives. |

### Table 4B — Question (B): Is the Chain Broken Today? (`6/9` — `0/3` broken caught)

- Valid cases (`01`, `02`, `03`, `05a`, `05b`, `08`): `6/6` PASS (`rc=0`).
- Broken cases (`04`, `06`, `07`): `0/3` caught — `2>/dev/null` hides verify codes `21` and `10`, `grep` drops dates and SANs, and `-verify_hostname` is omitted.

---

## Tool 5: OpenSSL One-Liner #2 (`awk + openssl x509` — Antonio Cortes)

### Table 5A — Question (A): March 15 Rule (**As copied: `4/9`** · **Leaf skipped: `6/9`**)

| Case | Expected (A) | Observed Output Summary | As Copied | Leaf Skipped | Reason for Miss |
|---|---|---|---|---|---|
| `01_p256_ca` | `affected` | `Issuer One` prints `ASN1 OID: prime256v1` | PASS | PASS | — |
| `02_p384_ca_p256_leaf` | `not affected` | `localhost` prints `ASN1 OID: prime256v1` (no `CA:FALSE`) | MISS | PASS | False-flags P-256 leaf as copied. |
| `03_rsa_chain` | `not affected` | 3 subject lines, no `ASN1 OID` | PASS | PASS | — |
| `04_incomplete_chain` | `unresolved` | 1 subject line (`localhost`), `rc=0`, no error | MISS | MISS | `2>/dev/null` hides verify code `21`. |
| `05a_cross_signed_p256_root` | `affected` | `Anchor Beta` prints `ASN1 OID: prime256v1` | PASS | PASS | — |
| `05b_cross_signed_clean_rsa` | `not affected` | `localhost` prints `ASN1 OID: prime256v1` (no `CA:FALSE`) | MISS | PASS | False-flags P-256 leaf as copied. |
| `06_expired_intermediate` | `unresolved` | 3 subject lines, no dates, `rc=0` | MISS | MISS | `2>/dev/null` hides verify code `10`; `grep` drops dates. |
| `07_wrong_hostname` | `not affected` | 3 subject lines, no `prime256v1` | PASS | PASS | Correct on pure Q(A). |
| `08_omitted_p256_root_in_store` | `affected` | `localhost` + `Issuer Nine` (`secp384r1`); `0` `prime256v1`, `0` mention of `Anchor Beta` | MISS | MISS | Wire-only (never checks trust store) and omits `Issuer:`, so `Anchor Beta` never appears. |

### Table 5B — Question (B): Is the Chain Broken Today? (`6/9` — `0/3` broken caught)

- Valid cases (`6/6` PASS); broken cases `04`, `06`, `07` (`0/3` caught) for the same reasons as One-Liner #1.

---

## Tool 6: `testssl.sh` v3.2.5 (Documented Mode: `-S --add-ca`)

With neutral certificate names, scanning all `52`–`55` output lines of `testssl.sh` for `p-?256|prime256|secp256` returned **`0` hits** on all `3` affected P-256 CA cases (`01`, `05a`, `08`, plus an extra `--openssl OpenSSL 3` run on `01`). The only cases mentioning `P-256` were clean leaf-P-256 cases `02` and `05b` (`Server key size: EC 256 bits (curve P-256)`).

### Table 6A — Question (A): March 15 Rule (`0 of 3` affected CA keys reported; `2/9` via `04`/`06` chain-of-trust rejection)

| Case | Expected (A) | Observed Key/Curve Output | Grade (A) | Reason for Miss |
|---|---|---|---|---|
| `01_p256_ca` | `affected` | `Server key size: RSA 2048 bits`; `Chain of trust: Ok`; `0` P-256 hits | MISS | Inspects public key curve on the leaf (`$HOSTCERT`) only; intermediate loop checks dates, `CN <-- Issuer`, and EKU, not CA public keys. |
| `02_p384_ca_p256_leaf` | `not affected` | `Server key size: EC 256 bits (curve P-256)` (leaf only; `0` CA key info) | MISS (no CA key check) | Reports leaf key only; omits `Issuer Two` (`P-384`) and `Anchor Alpha` (`RSA-4096`). |
| `03_rsa_chain` | `not affected` | `Server key size: RSA 2048 bits`; `Chain of trust: Ok`; `0` CA key info | MISS (no CA key check) | Does not inspect CA keys. |
| `04_incomplete_chain` | `unresolved` | `Chain of trust: NOT ok (chain incomplete)` | PASS (refuses trust) | Rejects incomplete chain (still no CA key check). |
| `05a_cross_signed_p256_root` | `affected` | `Server key size: RSA 2048 bits`; `Chain of trust: Ok`; `0` P-256 hits | MISS | Never prints CA public keys for `Issuer Five`, `Issuer Four`, or `Anchor Beta`. |
| `05b_cross_signed_clean_rsa` | `not affected` | `Server key size: EC 256 bits (curve P-256)` (leaf only; `0` CA key info) | MISS (no CA key check) | Reports leaf key only; omits CA keys. |
| `06_expired_intermediate` | `unresolved` | `Chain of trust: NOT ok (expired)`; `#1: expired! (2025-01-01)` | PASS (refuses trust) | Rejects expired intermediate (still no CA key check). |
| `07_wrong_hostname` | `not affected` | `Server key size: RSA 2048 bits`; `Chain of trust: Ok`; `0` CA key info | MISS (no CA key check) | Does not inspect CA keys. |
| `08_omitted_p256_root_in_store` | `affected` | `Server key size: RSA 2048 bits`; `Chain of trust: Ok`; `0` P-256 hits | MISS | Never prints `Issuer Nine` or trust-store root `Anchor Beta` key curves. |

### Table 6B — Question (B): Is the Chain Broken Today? (`9/9`)

| Case | Expected (B) | Observed Output | Grade (B) |
|---|---|---|---|
| `01`, `02`, `03`, `05a`, `05b`, `08` (`6` cases) | `valid today` | `Trust (hostname): Ok via SAN and CN`; `Chain of trust: Ok` | PASS (`6/6`) |
| `04_incomplete_chain` | `broken: incomplete` | `Chain of trust: NOT ok (chain incomplete)` (`Certificates provided: 1`) | PASS |
| `06_expired_intermediate` | `broken: expired inter` | `Chain of trust: NOT ok (expired)`; `#1: expired! (2025-01-01 00:00). Issuer Eight <-- Anchor Alpha` | PASS |
| `07_wrong_hostname` | `broken: wrong hostname` | `Trust (hostname): certificate does not match supplied URI` (`SAN: other-site.example.test`) | PASS |

---

## Diagnostic Appendix (General X.509 Guide, Not a March 15 Guide): Naive `s_client -showcerts | openssl x509`

Source: general OpenSSL X.509 tutorial pattern (`https://safeguard.sh/resources/blog/read-an-x509-certificate-with-openssl-fields-that-matter`). Included to document what happens when an operator pipes `-showcerts` straight into `openssl x509`: `openssl x509` parses only the first PEM block (the leaf) and silently discards every CA certificate in the chain (`0/9` right for the right reason on Q(A); `6/9` on Q(B), catching `0/3` broken chains).

---

## Limits & Out of Scope

- Local test fixtures only; no outside sites scanned.
- Not tested in this suite: public web checkers (`SSL Labs`, `Cloud Algebra`, `LichenPQC`), dual-root alternate-path chains where Chrome can build both a clean path and a P-256 path simultaneously, or expired leaf certificates (expired leaf + P-256 CA is covered separately in `test_chrome_root_check.py`).
- Every mode of `testssl.sh` was not tested — only its documented `-S --add-ca` server-defaults mode in v3.2.5.
