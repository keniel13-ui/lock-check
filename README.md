# LOCK CHECK v0.1.1

Type one website, get two strictly separate checks plus saved timestamped evidence (`0` LLM calls, Python 3 standard library only):

1. **Chrome, March 15, 2027 (Chrome 164+):** Does any **CA** certificate (`CA:TRUE`) in the verified chain use an **ECDSA P-256 (`prime256v1` / `secp256r1`)** key?
   - Answers: `affected` / `not affected` / `unresolved`.
   - A P-256 **leaf** certificate (`CA:FALSE`) does **not** trigger `affected`.
   - Any chain that cannot be completely read and verified is `unresolved`, never `not affected`.
   - On `affected` only, prints Google's operator fix instruction word for word.
2. **Post-quantum key exchange (separate column, never blended into Column 1):** Does the site negotiate hybrid `X25519MLKEM768` in TLS 1.3?
   - Answers: `yes` / `no` / `unknown`.

## Requirements
- Python 3 (standard library only; no third-party packages).
- OpenSSL 3.5+ with `X25519MLKEM768` support (LibreSSL is refused).
  - Intel macOS (Homebrew default): `/usr/local/opt/openssl@3/bin/openssl`
  - Apple Silicon macOS (Homebrew): pass `--openssl /opt/homebrew/opt/openssl@3/bin/openssl` (or set `LOCKCHECK_OPENSSL`)
  - Linux (OpenSSL 3.5+): pass `--openssl /usr/bin/openssl` (or your OpenSSL 3.5+ binary path)

## Usage
```bash
# Intel macOS (uses default /usr/local/opt/openssl@3/bin/openssl)
python3 lock_check.py google.com wikipedia.org

# Apple Silicon macOS
python3 lock_check.py --openssl /opt/homebrew/opt/openssl@3/bin/openssl google.com

# Linux (with OpenSSL 3.5+ supporting X25519MLKEM768)
python3 lock_check.py --openssl /usr/bin/openssl google.com

# Batch check from file & JSON output
python3 lock_check.py --targets-file sites.txt
python3 lock_check.py --json google.com

# Offline unit tests
python3 -m unittest -v test_lock_check.py
```

## Sample Output
```text
google.com [2026-12-07T02:19:57Z] -> Chrome 2027-03-15 (P-256 CA): affected | Deciding cert: C=US, O=Google Trust Services, CN=WE2 | ECDSA P-256 (prime256v1) (CA:TRUE, served) | PQ TLS 1.3 (X25519MLKEM768): yes
```

Raw served PEM chains, per-site JSON receipts, and per-run summary receipts (`run_summary_<utc>.json`: elapsed time, sites checked, unresolved count, column counts, `0` LLM calls) are saved under `evidence/` with UTC timestamps (`evidence/` is gitignored).

## Primary Sources
- Chrome Root Program announcement (CCADB public list, Dec 3, 2026): `https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o`
- Chrome Security Team blog (Dec 3, 2026): `https://blog.google/security/keeping-https-connections-safe-in-chrome/`

## Scope Boundary (v0.1.1)
Point-in-time TLS inspection from the machine running the script. Out of scope: banks' safety assessments, blockchains, public scoreboards, Firefox policy.

## License
MIT License — see [LICENSE](LICENSE).
