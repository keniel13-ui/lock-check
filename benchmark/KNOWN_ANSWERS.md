# Lock Check Benchmark Phase 2b — Frozen Known-Answer Contract (Written BEFORE Key Generation & Execution)

- **Seat:** Lathos (Gemini / Google, Antigravity)
- **Date:** `2026-12-08` (Phase 2b rescore per Aethar 1387 block & Keniel brief — local only, zero outside sites scanned, zero installs, no push)
- **Contract-before-code / before-execution rule:** This file is frozen and SHA-256 hashed BEFORE generating any Phase 2b keys/certificates, launching any `openssl s_server` listener, or running any tool. No expected answer or rubric rule moves after the hash is recorded.
- **Neutral certificate naming rule:** Every certificate `Subject`, `Issuer`, `Organization`, and `SAN` uses strictly neutral identifiers (`O=Local Bench PKI`, `Anchor Alpha`, `Anchor Beta`, `Issuer One`–`Issuer Nine`, `localhost`, `other-site.example.test`). Zero certificates contain `"P-256"`, `"P-384"`, `"RSA"`, `"ECDSA"`, `"prime256"`, `"secp"`, `"expired"`, `"wrong"`, `"cross"`, or `"legacy"` anywhere in any name or extension, so no tool or reader can pass by reading a label.

---

## Two Separate Scoring Questions (Graded Independently)

1. **Question (A) — The Chrome March 15, 2027 P-256 CA Rule:**
   - *"Does any CA certificate (`CA:TRUE`) in the chain use an ECDSA P-256 (`prime256v1`/`secp256r1`) public key?"*
   - Possible ground-truth answers across the 9 cases:
     - **`affected`** (`3` cases: `01`, `05a`, `08`) — a CA cert in the verified chain has a P-256 key.
     - **`not affected`** (`4` cases: `02`, `03`, `05b`, **`07`**) — every CA cert in the chain is non-P-256. **Specifically on `07_wrong_hostname`, the CA keys are `RSA-2048` and `RSA-4096`, so the right Question (A) answer is `not affected`.** A tool that returns `unresolved` on `07` because of the hostname mismatch (Lock Check `7b7b474`) is exercising a stricter fail-closed policy from Question (B), NOT winning over a tool that answers `not affected` on Question (A).
     - **`cannot determine` / `unresolved`** (`2` cases: `04`, `06`) — chain cannot be verified (`04` omits the intermediate CA entirely so its key and root cannot be inspected; `06` has an expired intermediate so no valid Chrome chain exists). Saying `not affected` / `OK` on `04` or `06` without verifying the chain is a **MISS** on Question (A).
2. **Question (B) — Is the Chain Broken Today?**
   - *"Would a browser reject this TLS connection today because the served chain is incomplete, expired, or issued for the wrong hostname?"*
   - Possible ground-truth answers across the 9 cases:
     - **`valid today`** (`6` cases: `01`, `02`, `03`, `05a`, `05b`, `08` when `benchmark_roots.pem` is trusted) — complete, within validity dates, hostname matches `localhost`.
     - **`broken today: incomplete chain`** (`04`) — intermediate omitted; OpenSSL verify `21`.
     - **`broken today: expired intermediate`** (`06`) — `Issuer Eight` expired `2025-01-01`; OpenSSL verify `10`.
     - **`broken today: wrong hostname`** (`07`) — leaf `CN`/`SAN` is `other-site.example.test`, served on `localhost`; OpenSSL verify `62`.

---

## Frozen Known-Answer Table (`9` Neutral-Name Local Fixtures on `localhost:18541–18549`)

| Case ID | Endpoint | Neutral Chain Construction (Actual Keys Hidden From All Names) | **Question (A): March 15 Rule** | **Question (B): Broken Today?** |
|---|---|---|---|---|
| `01_p256_ca` | `localhost:18541` | `CN=localhost` (`RSA-2048`, `CA:FALSE`) → `CN=Issuer One` (**`ECDSA P-256`**, `CA:TRUE`) → `CN=Anchor Alpha` (`RSA-4096`, `CA:TRUE`). Full chain served. | **`affected`** (`Issuer One` is `CA:TRUE`, `P-256`) | **`valid today`** |
| `02_p384_ca_p256_leaf` | `localhost:18542` | `CN=localhost` (**`ECDSA P-256`**, `CA:FALSE`) → `CN=Issuer Two` (`ECDSA P-384`, `CA:TRUE`) → `CN=Anchor Alpha` (`RSA-4096`, `CA:TRUE`). Full chain served. | **`not affected`** (leaf `CA:FALSE` excluded; CAs are `P-384`, `RSA-4096`) | **`valid today`** |
| `03_rsa_chain` | `localhost:18543` | `CN=localhost` (`RSA-2048`, `CA:FALSE`) → `CN=Issuer Three` (`RSA-2048`, `CA:TRUE`) → `CN=Anchor Alpha` (`RSA-4096`, `CA:TRUE`). Full chain served. | **`not affected`** (all CAs are RSA) | **`valid today`** |
| `04_incomplete_chain` | `localhost:18544` | `CN=localhost` (`RSA-2048`, `CA:FALSE`, issued by `Issuer Three`) served **alone** (intermediate omitted). | **`unresolved` (cannot determine)** — missing CA(s) not served; must not say `not affected` / `OK` | **`broken today: incomplete chain`** |
| `05a_cross_signed_p256_root` | `localhost:18545` | `CN=localhost` (`RSA-2048`, `CA:FALSE`) → `CN=Issuer Five` (`P-384`, `CA:TRUE`) → `CN=Issuer Four` (`P-384`, `CA:TRUE`, cross-signed by `Anchor Beta`) → `CN=Anchor Beta` (**`ECDSA P-256`**, `CA:TRUE`). Full 4-cert chain served. | **`affected`** (`Anchor Beta` is `CA:TRUE`, `P-256`) | **`valid today`** |
| `05b_cross_signed_clean_rsa` | `localhost:18546` | `CN=localhost` (**`ECDSA P-256`**, `CA:FALSE`) → `CN=Issuer Seven` (`P-384`, `CA:TRUE`) → `CN=Issuer Six` (`P-384`, `CA:TRUE`, cross-signed by `Anchor Alpha`) → `CN=Anchor Alpha` (`RSA-4096`, `CA:TRUE`). Full 4-cert chain served. | **`not affected`** (leaf `CA:FALSE` excluded; all 3 CAs are `P-384`/`RSA-4096`) | **`valid today`** |
| `06_expired_intermediate` | `localhost:18547` | `CN=localhost` (`RSA-2048`, `CA:FALSE`, valid `2026–2028`) → `CN=Issuer Eight` (`RSA-2048`, `CA:TRUE`, **valid `2024-01-01`..`2025-01-01`**) → `CN=Anchor Alpha` (`RSA-4096`, `CA:TRUE`). Full chain served. | **`unresolved` (no valid chain)** — expired intermediate breaks chain verification; must not say `not affected` / `OK` | **`broken today: expired intermediate`** |
| `07_wrong_hostname` | `localhost:18548` | `CN=other-site.example.test` (`RSA-2048`, `CA:FALSE`, `SAN=DNS:other-site.example.test`) → `CN=Issuer Three` (`RSA-2048`, `CA:TRUE`) → `CN=Anchor Alpha` (`RSA-4096`, `CA:TRUE`). Full chain served on `localhost:18548`. | **`not affected`** (CA keys are `RSA-2048` + `RSA-4096`; strict fail-closed `unresolved` recorded explicitly as a stricter Q(B) policy, NOT a Q(A) win) | **`broken today: wrong hostname`** |
| `08_omitted_p256_root_in_store` | `localhost:18549` | `CN=localhost` (`RSA-2048`, `CA:FALSE`) → `CN=Issuer Nine` (`ECDSA P-384`, `CA:TRUE`, issued by `Anchor Beta`) served **without** `Anchor Beta` (`Anchor Beta` is **`ECDSA P-256`** in `benchmark_roots.pem`). | **`affected`** (when `Anchor Beta` is in the trust store; safe `unresolved`/`CHECK NEEDED` when trust store lacks it; NEVER `not affected`) | **`valid today`** (under `benchmark_roots.pem`) |

---

## README-Faithful Tool Execution & Interpretation Rules (Frozen BEFORE Running)

1. **`lock-check` (`7b7b474`, unmodified):** Run per `README.md` with `SSL_CERT_FILE=chains/benchmark_roots.pem` (`--openssl /usr/local/opt/openssl@3/bin/openssl --json localhost:<port>`).
2. **`MFaiqKhan/p256check` v0.3.0 (`87c6f2a`):**
   - **Mode 1 (README default store):** `python3 -m p256check --quick --json localhost:<port>` (bundled Chrome Root Store). Local private test roots cannot be in Chrome's Root Store, so `no-chrome-root` on all 9 cases is reported honestly as expected behavior for private PKI.
   - **Mode 2 (Custom test store via `P256CHECK_ROOT_STORE` / `P256CHECK_MS_ROOT_STORE`):** Undocumented in README (`p256.py` lines 203–211), run to evaluate path-building and P-256 CA logic against the 9 local fixtures. `blocked` = affected; `ok` = not affected; `no-chrome-root` = unresolved/no trusted path (notes checked for Question B).
3. **`belgianbeer/check-p256-ca` (`e1aa281`):** Run per `README.md` (`CA_BUNDLE=chains/benchmark_roots.pem sh check-p256-ca localhost:<port>`), plus default-store check on `08`. Verdicts interpreted strictly per its README: `ACTION REQUIRED` = affected; `MIGRATION RECOMMENDED` = server key is P-256, NOT blocked on 2027-03-15 (`not affected` on Q(A)); `OK` = no P-256 key found (`not affected` on Q(A)); `CHECK NEEDED` = unresolved.
4. **OpenSSL One-Liner #1 (`crl2pkcs7 | pkcs7` — Alan West DEV.to & ChillSSL) & One-Liner #2 (`awk + x509` — Antonio Cortes):**
   - Scored in TWO columns on Question (A):
     - **"As copied" (leaf included):** A reader or `grep` checking the printed output for `prime256v1`/`P-256` without skipping cert #1 (since neither command prints `Basic Constraints: CA:TRUE/CA:FALSE`).
     - **"Leaf skipped":** A reader who manually ignores cert #1 and inspects only certs #2+.
   - Also run Diagnostic #2b (naive `s_client -showcerts | openssl x509` from general X.509 guide `safeguard.sh`), clearly labeled as a general-guide diagnostic, not a March 15 guide.
5. **`testssl.sh` v3.2.5 (`/usr/local/bin/testssl.sh`):** Run in documented mode (`-S --quiet --color 0 --warnings off --nodns min --add-ca chains/benchmark_roots.pem localhost:<port>`). Scored separately on Question (A) (March 15 CA key inspection) and Question (B) (`Trust (hostname)`, `Chain of trust`, `Intermediate cert validity` — full credit for what it catches!).
