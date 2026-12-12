---
name: opca
description: Manage X.509/TLS and OpenSSH Certificate Authorities stored in 1Password with the opca CLI. Use when initializing CAs, issuing/signing/renewing/revoking TLS or SSH certificates, exporting PKCS#12 (.p12) bundles (including Home Assistant mTLS), publishing CRLs/KRLs, or pruning expired certs.
---

Use `opca` as a scriptable CLI backed by 1Password. Inspect existing config and vaults first, keep secrets off stdout and shell history, and follow vault boundaries.

## Core Rules

1. **Always run non-interactively with JSON**: pass `--non-interactive --json` on every `opca` invocation so bare or missing-input calls never launch the interactive TUI and responses are structured.
2. **Inspect before mutating**: run `opca config show --non-interactive --json` (and `opca config vaults --non-interactive --json` if vaults are unknown) before creating CAs or issuing certificates.
3. **Verify flags against `--help`**: check `opca <subcommand> --help` instead of guessing flags.
4. **Protect secrets**:
   - Keep private keys and raw PKCS#12 passphrases out of command arguments and output.
   - Prefer `--store-p12` (auto-generates and stores concealed `p12_passphrase` + `<cn>.p12` in 1Password), `--p12-pass "op://<vault>/<item>/<field>"`, or `--p12-pass-env <VAR>`.
   - Prefer `op://...` public key references (`--pub-key "op://..."`) over writing temporary keys to disk.
   - Report `op://` references (`cert_ref`, `key_ref`, `p12_pass_ref`) back to the user rather than raw key/passphrase material.
5. **Respect vault separation & CA guardrails**:
   - Keep Root CAs in `--root-vault` (`PKI-Root`), Intermediate CAs & cert ledgers in `--ca-vault` (`PKI-Intermediate`), SSH CAs & certs in `--ssh-vault` (`SSH-CA`), and workload copies in `--dest-vault` (`App-Secrets`).
   - Issue leaf certificates from an Intermediate CA; pass `--allow-root-leaf` only when the user explicitly asks to sign directly from a Root CA.
6. **Desktop auth UX**: when `auth` is `desktop` (or `auto` without `OP_SERVICE_ACCOUNT_TOKEN`), signing and write operations trigger a 1Password Touch ID / approval prompt — warn the user right before running them.

## Reference Routing

Read only the sibling reference matching the task:

- **X.509 / TLS CAs, CSRs, PKCS#12 (`.p12`), Home Assistant Nabu Casa mTLS, CRLs, verification**: read [`references/x509.md`](references/x509.md).
- **OpenSSH User/Host CAs, signing, `--native-ssh-item`, `ssh login`, KRLs**: read [`references/ssh.md`](references/ssh.md).

## Expiry Hygiene & Completion

- Preview cleanup with `opca prune --older-than 30d --dry-run --non-interactive --json` before archiving expired certs (`--x509-only` / `--ssh-only`). Revoked certs are always retained for CRL/KRL history.
- Before reporting done: confirm the resulting serial, expiry, `op://` references (never raw secrets), and—after any revocation—that the CRL (`--update-crl`) or KRL (`--update-krl`) was rebuilt.
