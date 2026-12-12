# opca

[![CI](https://github.com/chrillebile/opca/actions/workflows/ci.yml/badge.svg)](https://github.com/chrillebile/opca/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/chrillebile/opca)](https://github.com/chrillebile/opca/releases)
[![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?logo=go)](go.mod)

`opca` is a Go CLI and interactive terminal UI implementing an **X.509/TLS Certificate Authority** and an **OpenSSH Certificate Authority** stored directly in **1Password** via the official [`github.com/1password/onepassword-sdk-go`](https://github.com/1password/onepassword-sdk-go) SDK.

## Why `opca`?

Running a private CA for a homelab, small team, or personal infrastructure usually forces an awkward trade-off:

- **Ad-hoc OpenSSL / `ssh-keygen` scripts** leave unencrypted or passphrase-cluttered CA private keys sitting on a laptop filesystem, scatter issued certificates across folders, and make renewals, CRLs, and KRLs error-prone.
- **Dedicated CA servers** (HashiCorp Vault, Step CA, EJBCA) are great at scale, but require hosting, backing up, securing, and keeping another always-on service running just to sign a handful of TLS or SSH certs.

If you already use **1Password**, you already have an encrypted, synced, audited, and biometric-gated secret store:

- **Zero extra infrastructure** — your 1Password vaults *are* the CA database, synced across your devices and backed up with your 1Password account.
- **CA keys stay off disk** — Root, Intermediate, and SSH CA private keys are read from 1Password into memory solely during signing and zeroed immediately afterward.
- **Built-in blast-radius isolation** — keep offline-style Root CAs in a Touch ID–gated vault, Intermediate CAs in an operational vault, and workload secrets in dedicated destination vaults (`--dest-vault`) with stable `op://` references.
- **Full lifecycle & mobile ergonomics** — track serials, renew certificates, publish CRLs/KRLs, and store AES-256 `.p12` bundles right alongside their passphrases so phones and watches can pull client certs directly from 1Password.

## Features

- **X.509 / TLS CA**
  - Self-signed Root CAs and Intermediate CAs with optional Name Constraints (`--permitted-dns`, `--excluded-dns`, `--permitted-cidr`, `--excluded-cidr`) enforced before signing leaf certs, plus `MaxPathLen` enforcement and a Root-leaf guardrail (`--allow-root-leaf`).
  - Leaf key + certificate issuance (`server`, `client`, `mtls`, `code-signing` profiles) and PKCS#10 CSR signing (`cert sign`).
  - Lifecycle management: list, inspect, export PEM or AES-256 PKCS#12 (`.p12` via `--out-p12`, with `--p12-pass op://...` or opt-in `--store-p12` to save the `.p12` bundle and auto-generated `p12_passphrase` in 1Password), renew (with optional `--revoke-old` and automatic `--dest-vault` inheritance), revoke certificates (`cert revoke --update-crl`) or Intermediate CAs (`ca revoke --update-crl`), RFC 5280 CRL generation/export, and certificate verification (`verify --check-crl`).
  - Key algorithms: `ecdsa-p256`, `ecdsa-p384`, `ed25519`, `rsa-2048`, `rsa-4096`.
- **OpenSSH CA**
  - Separate **User CA** and **Host CA** support (`ed25519`, `ecdsa-p256`, `ecdsa-p384`, `rsa-4096`).
  - Sign local `.pub` files or 1Password `op://...` public key references (`ssh sign --pub-key op://...`), generate + sign keypairs (`ssh issue`, with `--native-ssh-item` for 1Password SSH Agent compatibility), or run 1-command short-lived certs from named profiles (`opca ssh login [profile]`).
  - Pure-Go binary OpenSSH Key Revocation List (`PROTOCOL.krl` v1) generation/export (`ssh krl generate` / `export`) and inline rebuild on revoke (`ssh cert revoke --update-krl`).
  - Ready-to-paste `sshd_config` (`TrustedUserCAKeys`, `HostCertificate`), `known_hosts` (`@cert-authority`), and client `~/.ssh/config` (`IdentityFile` + `CertificateFile`) snippets.
- **Interactive Terminal UI & Scriptable CLI**
  - Running `opca` in a TTY launches an interactive TUI with a guided **First-Run Setup Wizard** when unconfigured, plus live vault/CA/certificate pickers, `~/.ssh/*.pub` auto-discovery, PKCS#12 password prompts, and vault pruning.
  - Every operation is available as a scriptable subcommand with `--json` output and atomic `0600` private key and `.p12` exports.
- **1Password Native Security & Vault Hygiene**
  - Supports **1Password Desktop App integration** (Touch ID / biometrics) and **1Password Service Account tokens** (`OP_SERVICE_ACCOUNT_TOKEN`).
  - CA private keys never touch local disk — signing happens strictly in memory with byte-buffer zeroing.
  - Multi-vault separation (`--root-vault`, `--ca-vault`, `--ssh-vault`) plus **split-vault stable destination items** (`--dest-vault` creates/upserts a single `TLS: <cn>` or `SSH: <keyid>` item whose `op://` URI stays stable across renewals while the CA ledger retains full per-serial history).
  - Automated expired certificate archiving via `opca prune`.

---

## Installation

### Homebrew (macOS)

```bash
brew install chrillebile/tap/opca
```

### Prebuilt Binaries

Download prebuilt archives from [GitHub Releases](https://github.com/chrillebile/opca/releases):

- **macOS (`darwin` `arm64`/`amd64`)**: Built with `CGO_ENABLED=1` for 1Password Desktop App (Touch ID / biometrics) and Service Account support.
- **Linux (`amd64`/`arm64`)**: Static pure-Go binaries (`CGO_ENABLED=0`) for Service Account token usage (`OP_SERVICE_ACCOUNT_TOKEN`).

### Build from Source

> **Note on CGO**: Desktop App integration (`WithDesktopAppIntegration`) requires `CGO_ENABLED=1` on macOS and Linux. Service Account builds work in pure Go (`CGO_ENABLED=0`).

```bash
# Install via Go
CGO_ENABLED=1 go install github.com/chrillebile/opca/cmd/opca@latest

# Or clone and build with Make
make build          # Native build (Desktop App biometrics & Service Account tokens)
make install        # Install to $(PREFIX)/bin/opca (defaults to /usr/local/bin/opca)
make build-static   # Static pure-Go build for CI / containers (Service Account token only)
```

---

## 1Password Authentication Setup

### First-Run Guided Setup

Simply run `opca` in a terminal with no prior configuration: if neither a Desktop account nor `OP_SERVICE_ACCOUNT_TOKEN` is configured, `opca` launches the **First-Run Setup Wizard** to choose authentication mode, connect to 1Password, select default vaults, and save `~/.config/opca/config.yaml`.

### Option 1: 1Password Desktop App (Touch ID / Biometrics)

Best for interactive Root CA operations, intermediate signing, and day-to-day admin work.

1. Open the 1Password desktop app -> **Settings > Developer** -> enable **Integrate with other apps**.
2. Find your account name at the top-left of the 1Password sidebar.
3. Save defaults in `~/.config/opca/config.yaml`:

```bash
opca config set --auth desktop --account "Your Account Name" --vault "PKI-Intermediate" --root-vault "PKI-Root" --ssh-vault "SSH-CA"
```

### Option 2: 1Password Service Account (Headless / CI)

Best for automated certificate issuance scoped to specific vaults.

```bash
export OP_SERVICE_ACCOUNT_TOKEN="ops_..."
opca config vaults
```

### Recommended Vault Separation

| Vault | Purpose | Who Has Access |
|---|---|---|
| `PKI-Root` | Offline-style Root CAs | Human admins (Desktop App + Touch ID) |
| `PKI-Intermediate` | Intermediate CAs, leaf cert ledger, CRLs | Admins + CI service accounts |
| `SSH-CA` | SSH User & Host CAs, SSH cert ledger, KRLs | Admins + bastion/SSH automation |
| `App-Secrets` | Application-specific issued keys & certs (`--dest-vault`) | Target workload / `op run` / External Secrets |

---

## Quickstart

### Interactive Mode

```bash
opca
# or explicitly:
opca ui
```

### X.509 / TLS Examples

```bash
# 1. Initialize Root CA in PKI-Root
opca ca init homelab-root --cn "Homelab Root CA" --org "Homelab" --ttl 10y --root-vault PKI-Root

# 2. Create a name-constrained Intermediate CA in PKI-Intermediate
opca ca intermediate homelab-inter \
  --issuer homelab-root --issuer-vault PKI-Root --ca-vault PKI-Intermediate \
  --cn "Homelab Intermediate CA" --permitted-dns .internal --ttl 3y

# 3. Issue a server certificate (stored as stable `TLS: api.internal` in App-Secrets + PKCS#12 export)
opca cert issue --ca homelab-inter --cn api.internal \
  --san dns:api.internal --san ip:10.0.0.5 \
  --profile server --ttl 90d --dest-vault App-Secrets \
  --out-cert ./api.crt.pem --out-key ./api.key.pem --out-chain ./api.fullchain.pem \
  --out-p12 ./api.p12 --p12-pass-env P12_PASS

# 4. Sign an external CSR (use --allow-root-leaf only if signing intentionally from a Root CA)
opca cert sign --ca homelab-inter --csr ./service.csr --profile mtls --ttl 90d --out-cert ./service.crt.pem

# 5. Renew (inherits --dest-vault and updates stable item), revoke (+ rebuild CRL), and verify
opca cert renew api.internal --ttl 90d --revoke-old
opca cert revoke api.internal --reason superseded --update-crl
opca verify --ca homelab-inter --cert ./api.crt.pem --dns api.internal --check-crl

# 6. Revoke a compromised Intermediate CA and rebuild the Root CA's CRL
opca ca revoke homelab-inter --reason ca-compromise --update-crl
```

### OpenSSH Examples

```bash
# 1. Create User and Host SSH CAs
opca ssh ca init eng-user --role user --ssh-vault SSH-CA
opca ssh ca init infra-host --role host --ssh-vault SSH-CA

# 2. Print sshd_config / known_hosts setup snippets
opca ssh ca snippet eng-user
opca ssh ca snippet infra-host --pattern "*.internal"

# 3. Sign a local public key OR a public key stored in 1Password via op://
opca ssh sign --ca eng-user --pub-key ~/.ssh/id_ed25519.pub \
  --principals alice,deploy --key-id "alice@example.com" --ttl 8h \
  --out ~/.ssh/id_ed25519-cert.pub

opca ssh sign --ca eng-user --pub-key "op://Personal/Laptop SSH Key/public key" \
  --principals alice --ttl 8h --out ~/.ssh/laptop-cert.pub

# 4. Generate + sign a user keypair stored as a native 1Password SSH Key item (SSH Agent compatible)
opca ssh issue --ca eng-user --principals alice --key-id "alice@example.com" --ttl 8h \
  --native-ssh-item --out-dir ~/.ssh
# Prints an ~/.ssh/config snippet pairing IdentityFile (.pub) and CertificateFile (-cert.pub)

# 5. Revoke a compromised certificate and rebuild the binary KRL immediately
opca ssh cert revoke <serial-or-keyid> --update-krl
```

### OpenSSH Login Profiles (`opca ssh login`)

Add reusable `ssh_profiles` entries to `~/.config/opca/config.yaml`:

```yaml
ssh_profiles:
  prod:
    ca: eng-user
    pub_key: "op://Personal/Work SSH Key/public key"
    principals: ["alice", "deploy"]
    ttl: 8h
    out: ~/.ssh/opca_prod-cert.pub
```

Then request a fresh short-lived certificate before connecting:

```bash
opca ssh login --list
opca ssh login prod
```

When `pub_key` is an `op://` reference, `opca ssh login` also writes the matching `.pub` file alongside `-cert.pub` and prints a ready-to-use `~/.ssh/config` `CertificateFile` snippet for the 1Password SSH Agent.

### Consuming Secrets with `op://` References & Vault Pruning

In the CA vault, issued certificates preserve immutable per-serial titles (`Cert: <cn> [<short-serial>]`, `SSH Cert: <key_id> [<short-serial>]`). When `--dest-vault` is specified, `opca` maintains a single stable item in the destination vault (`TLS: <cn>` or `SSH: <key_id>`) so workloads keep stable `op://` references across renewals:

- `op://App-Secrets/TLS: api.internal/private_key`
- `op://App-Secrets/TLS: api.internal/certificate`
- `op://App-Secrets/TLS: api.internal/fullchain`

Archive expired, non-revoked certificates older than a threshold (never touching revoked items whose serials must remain for CRL/KRL generation):

```bash
opca prune --older-than 30d --dry-run
opca prune --older-than 30d          # or restrict with --x509-only / --ssh-only
```

Use `opca cert show <serial-or-cn>` or `opca ssh cert show <serial-or-keyid>` to inspect exact `op://` references.

---

## Example: Home Assistant mTLS (Nabu Casa / Home Assistant Link)

Starting in **Home Assistant 2026.12**, [Home Assistant Link (Nabu Casa Remote UI) supports requiring client certificates (mTLS)](https://github.com/NabuCasa/hass-nabucasa/issues/1201). Because Nabu Casa relays connections by SNI and terminates TLS directly inside your Home Assistant instance, enabling remote client-certificate enforcement rejects unauthenticated traffic at the TLS handshake before any request reaches the Home Assistant login page or API — while keeping normal Home Assistant authentication and MFA intact afterward.

### 1. Create a Home Assistant Client CA and Export the Chain

Use a dedicated Intermediate CA so you can easily rotate trust for Home Assistant clients without affecting other certificates:

```bash
# Skip if you already have a Root CA
opca ca init home-root --cn "Home Root CA" --org "Home" --ttl 10y --root-vault PKI-Root

# Create a dedicated Intermediate CA for Home Assistant mTLS clients
opca ca intermediate ha-clients \
  --issuer home-root --issuer-vault PKI-Root --ca-vault PKI-Intermediate \
  --cn "Home Assistant Clients CA" --key-type ecdsa-p384 --ttl 5y

# Export the full CA chain PEM (Intermediate + Root) for Home Assistant
opca ca export ha-clients --chain --out ./ha-clients-ca.pem
```

### 2. Issue a `.p12` Client Certificate per Device (Stored in 1Password)

Issue one client certificate per device using `--profile client`, `--key-type ecdsa-p256` (the default), and `--store-p12`. Using ECDSA P-256 works reliably across Android, Wear OS, and iOS (avoiding RSA WebSocket handshake errors such as `OSStatus -9800` on iOS). Passing `--store-p12` generates a strong random passphrase, saves it as a concealed `p12_passphrase` field in 1Password, and attaches the AES-256 encrypted `.p12` bundle directly to the 1Password item:

```bash
opca cert issue --ca ha-clients --cn ha-android --profile client --key-type ecdsa-p256 --ttl 365d --store-p12
opca cert issue --ca ha-clients --cn ha-watch   --profile client --key-type ecdsa-p256 --ttl 365d --store-p12
opca cert issue --ca ha-clients --cn ha-iphone  --profile client --key-type ecdsa-p256 --ttl 365d --store-p12
```

- Because the `.p12` bundle and `p12_passphrase` live in 1Password, you can download each `.p12` attachment and copy `p12_passphrase` straight from the **1Password app** on your phone (or export locally at any time with `opca cert export ha-watch --out-p12 ./ha-watch.p12`, which automatically reuses the saved `p12_passphrase`).
- Prefer to supply your own passphrase stored in another 1Password item? Pass `--p12-pass "op://<Vault>/<Item>/<field>"` instead of auto-generating one.
- Note that the `.p12` files belong **only on your client devices** — Home Assistant itself only needs the public `ha-clients-ca.pem` chain above.

### 3. Configure Home Assistant (2026.12+)

1. Copy `ha-clients-ca.pem` to your Home Assistant config or SSL directory (for example `/ssl/ha-clients-ca.pem`).
2. In Home Assistant, open **Settings -> System -> Network**:
   - Set **SSL peer certificate path** to `/ssl/ha-clients-ca.pem` (or configure `http.ssl_peer_certificate` in `configuration.yaml`).
   - Enable **Require client certificates for remote access**.
3. Restart Home Assistant if prompted, and keep local network access available while verifying your devices so you don't lock yourself out.

### 4. Install the Client Certificates on Devices

#### Android (Phone / Tablet)

1. Open the **1Password** app on your phone, download the `ha-android.p12` attachment, and copy its `p12_passphrase` field (or copy `ha-android.p12` via `opca cert export ha-android --out-p12 ./ha-android.p12`).
2. Open **Settings -> Security & privacy -> More security settings -> Encryption & credentials -> Install a certificate -> VPN & app user certificate** (exact menu names vary slightly by vendor).
3. Select `ha-android.p12`, paste `p12_passphrase`, and give the credential a name.
4. Open the **Home Assistant Companion App**; when connecting to your Nabu Casa URL, Android will prompt you to pick the installed client certificate.
5. Delete the downloaded `ha-android.p12` file from device storage once imported.

#### Android Watch (Wear OS)

Wear OS does not share your phone's credential store, and the phone Companion App cannot automatically transfer client certificates to the watch:

1. Export or download `ha-watch.p12` (for example `opca cert export ha-watch --out-p12 ./ha-watch.p12`) and make it accessible during watch onboarding (for example via your phone/watch prompt or `adb push` if needed).
2. Open the **Home Assistant Companion App on your Wear OS watch** and follow onboarding; when it detects mTLS enforcement, it prompts directly for a PKCS#12 (`.p12`) client certificate and `p12_passphrase`.
3. To replace a certificate later, log out of the Wear OS Companion App to re-run onboarding with the new `.p12`.
4. Delete `ha-watch.p12` from temporary storage once imported.

> **Compatibility tip for older Wear OS / Android builds**: If the watch reports a PKCS#12 decryption error (such as `SecretKeyFactory not available`) on modern AES-256 `.p12` bundles, export the PEM files and re-bundle with OpenSSL's legacy cipher flags:
>
> ```bash
> opca cert export ha-watch --include-key --fullchain --out-dir ./tmp-watch
> openssl pkcs12 -export -legacy \
>   -inkey ./tmp-watch/ha-watch.key.pem \
>   -in ./tmp-watch/ha-watch.crt.pem \
>   -certfile ./ha-clients-ca.pem \
>   -out ./ha-watch-legacy.p12
> rm -rf ./tmp-watch
> ```

#### iPhone (iOS)

1. Open the **1Password** app on your iPhone, save the `ha-iphone.p12` attachment to Files (or export it via `opca cert export ha-iphone --out-p12 ./ha-iphone.p12` and AirDrop it), and copy its `p12_passphrase` field.
2. Open the **Home Assistant Companion App** -> **Settings -> Companion App -> \<your server\> -> Client Certificate** (or select it during initial server setup), choose `ha-iphone.p12`, and paste `p12_passphrase`.
3. *(Optional, for Safari / browser access)*: Tap `ha-iphone.p12` in the Files app to download the configuration profile, then install it under **Settings -> General -> VPN & Device Management**.
4. Delete `ha-iphone.p12` from Files once imported.

### 5. Renewing & Handling Lost Devices

Renew any device certificate before expiry — `opca cert renew` automatically inherits `--store-p12`, reuses the saved `p12_passphrase`, and attaches the updated `.p12` in 1Password:

```bash
opca cert renew ha-iphone --ttl 365d --revoke-old
```

> **Note on revocation**: Home Assistant's `ssl_peer_certificate` verifies client certificates against the CA file without automatic CRL checks. If a device is lost or stolen, revoke the dedicated `ha-clients` Intermediate CA (`opca ca revoke ha-clients --reason key-compromise --update-crl`), create a replacement Intermediate CA, update `ha-clients-ca.pem` on Home Assistant, and re-issue `.p12` bundles for your remaining devices.

---

## AI Agent Skills

`opca` ships two embedded Agent Skills:

- **[`opca`](skills/opca/SKILL.md)** — General X.509/TLS & OpenSSH CA workflows (`--non-interactive --json`, vault separation, `op://` secret hygiene).
- **[`opca-home-assistant-mtls`](skills/opca-home-assistant-mtls/SKILL.md)** — End-to-end Home Assistant 2026.12+ Nabu Casa mTLS setup for Android, Android Watch (Wear OS), and iPhone.

```bash
# Install all bundled skills locally (defaults to ~/.agents/skills/)
opca skills install

# Or install a single skill / target a specific agent / project / custom path
opca skills install --skill opca-home-assistant-mtls
opca skills install --scope project
opca skills install --agent claude         # also supports: agents, codex, gemini, all
opca skills install --dir /path/to/skills --force

# Inspect embedded skills
opca skills list
opca skills show --skill opca-home-assistant-mtls
```

Or install directly from GitHub via the Skills CLI:

```bash
npx skills add chrillebile/opca
```

---

## Development & Testing

```bash
# Unit, OpenSSL/ssh-keygen interop, service, TUI helper, and CLI E2E tests
make test

# Live 1Password integration test (uses a dedicated scratch vault and cleans up created items)
OP_SERVICE_ACCOUNT_TOKEN=... OPCA_TEST_VAULT="opca-test" make test-integration

# Optional cross-vault --dest-vault integration test
OP_SERVICE_ACCOUNT_TOKEN=... OPCA_TEST_VAULT="opca-test" OPCA_TEST_DEST_VAULT="opca-test-dest" make test-integration
```
