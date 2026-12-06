# LOCK CHECK v0

Type one website, get two strictly separate checks plus saved timestamped evidence:

1. **Chrome, March 15, 2027 (Chrome 164+):** Does any **CA** certificate (`CA:TRUE`) in the verified chain use an **ECDSA P-256 (`prime256v1` / `secp256r1`)** key?
   - Answers: `affected` / `not affected` / `unresolved`.
   - A P-256 **leaf** certificate (`CA:FALSE`) does **not** trigger `affected`.
   - Any chain that cannot be completely read and verified is `unresolved`, never `not affected`.
   - On `affected` only, prints Google's operator fix instruction word for word.
2. **Post-quantum key exchange (separate column, never blended into Column 1):** Does the site negotiate hybrid `X25519MLKEM768` in TLS 1.3?
   - Answers: `yes` / `no` / `unknown`.

## Requirements
- Python 3 (standard library only; no third-party installs).
- OpenSSL 3.x with `X25519MLKEM768` support (default: `/usr/local/opt/openssl@3/bin/openssl`; LibreSSL is refused).

## Usage
```bash
python3 lock_check.py google.com wikipedia.org
python3 lock_check.py --targets-file sites.txt
python3 lock_check.py --json google.com
python3 -m unittest -v test_lock_check.py
```

Raw served PEM chains, per-site JSON receipts, and per-run summary receipts (`run_summary_<utc>.json`: elapsed time, sites checked, unresolved count, column counts, `0` LLM calls) are saved under `evidence/` with UTC timestamps.

## Primary Sources
- Chrome Root Program announcement (CCADB public list, Dec 3, 2026): `https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o`
- Chrome Security Team blog (Dec 3, 2026): `https://blog.google/security/keeping-https-connections-safe-in-chrome/`

## Scope Boundary (v0)
One-host (or multi-host CLI) point-in-time TLS inspection from this machine. Out of scope for v0: banks' safety assessments, blockchains, public scoreboards, Firefox policy.
