---
name: opca-home-assistant-mtls
description: End-to-end Home Assistant 2026.12+ remote mTLS setup over Nabu Casa (Home Assistant Link) using opca and 1Password. Use when setting up, adding devices to, rotating, or revoking client certificates for Home Assistant on Android, Android Watch (Wear OS), or iPhone.
---

Guide or automate a full Home Assistant 2026.12+ mTLS setup over Nabu Casa (Home Assistant Link) backed by `opca` and 1Password. Always pass `--non-interactive --json` on every `opca` call, never print raw private keys or passphrases, and report only `op://` references.

## Step 1: Inspect Config, Vaults, and Devices

1. Run `opca config show --non-interactive --json` and `opca config vaults --non-interactive --json`.
2. Confirm with the user:
   - Home Assistant is running **2026.12+** with **Nabu Casa / Home Assistant Link** enabled.
   - Which client devices need certificates (e.g., `ha-android`, `ha-watch`, `ha-iphone`).
   - Target vaults (`--root-vault` e.g. `PKI-Root`, `--ca-vault` e.g. `PKI-Intermediate`, optional `--dest-vault`).
3. If `auth` is `desktop` (or `auto` without `OP_SERVICE_ACCOUNT_TOKEN`), warn the user before write/signing commands that 1Password Touch ID / approval prompts will appear.

Completion criterion: vault layout, device list, and HA 2026.12+ prerequisite are confirmed.

## Step 2: Create or Reuse the `ha-clients` Intermediate CA

Check existing CAs first with `opca ca list --non-interactive --json`.

1. If no Root CA exists yet, create one:
   ```bash
   opca ca init home-root --cn "Home Root CA" --org "Home" --ttl 10y --root-vault PKI-Root --non-interactive --json
   ```
2. If no dedicated Home Assistant client Intermediate CA exists, create `ha-clients` (isolating HA clients makes lost-device trust rotation painless):
   ```bash
   opca ca intermediate ha-clients \
     --issuer home-root --issuer-vault PKI-Root --ca-vault PKI-Intermediate \
     --cn "Home Assistant Clients CA" --key-type ecdsa-p384 --ttl 5y --non-interactive --json
   ```
3. Export the **public** CA chain PEM (Intermediate + Root) for Home Assistant:
   ```bash
   opca ca export ha-clients --chain --out ./ha-clients-ca.pem --non-interactive --json
   ```

Completion criterion: `ha-clients` exists and `./ha-clients-ca.pem` contains the public CA chain (no private keys).

## Step 3: Issue `.p12` Client Certificates Stored in 1Password

Issue one client certificate per device using `--profile client`, `--key-type ecdsa-p256` (avoids iOS RSA WebSocket handshake errors such as `OSStatus -9800`), and `--store-p12` (auto-generates and stores concealed `p12_passphrase` + `<cn>.p12` attachment in 1Password):

```bash
opca cert issue --ca ha-clients --cn ha-android --profile client --key-type ecdsa-p256 --ttl 365d --store-p12 --non-interactive --json
opca cert issue --ca ha-clients --cn ha-watch   --profile client --key-type ecdsa-p256 --ttl 365d --store-p12 --non-interactive --json
opca cert issue --ca ha-clients --cn ha-iphone  --profile client --key-type ecdsa-p256 --ttl 365d --store-p12 --non-interactive --json
```

(Pass `--p12-pass "op://<vault>/<item>/<field>"` only if reusing an existing 1Password passphrase.)

Completion criterion: each device cert is issued and its serial, expiry, and `p12_pass_ref` (`op://...`) are recorded without printing any raw passphrase or private key.

## Step 4: Configure Home Assistant (2026.12+)

Only copy the **public** `ha-clients-ca.pem` to Home Assistant — never place `.p12` files or private keys on the Home Assistant host.

Check whether you have user-approved access to the Home Assistant host (e.g., SSH or a mounted config share):

- **If you do NOT have access to Home Assistant**, guide the user step by step and wait for their confirmation before moving on to Step 5:
  1. Give them the exact local path to `./ha-clients-ca.pem` and instruct them to copy it to `/ssl/ha-clients-ca.pem` on their Home Assistant host (via the Samba/Studio Code Server/SSH add-on or UI file upload).
  2. Walk them through opening **Settings -> System -> Network** in Home Assistant, setting **SSL peer certificate path** to `/ssl/ha-clients-ca.pem` (or `http.ssl_peer_certificate: /ssl/ha-clients-ca.pem` in `configuration.yaml`), and enabling **Require client certificates for remote access**.
  3. Remind them to restart Home Assistant if prompted and keep local LAN access available for recovery until every device is verified.
- **If you DO have access**, copy only `./ha-clients-ca.pem` to `/ssl/ha-clients-ca.pem` (with user approval), then guide or assist them with enabling **SSL peer certificate path** and **Require client certificates for remote access** in **Settings -> System -> Network**, restarting Home Assistant, and keeping local LAN access available.

Completion criterion: the user confirms remote mTLS is active on Home Assistant (rejecting unauthenticated TLS handshakes) while LAN recovery remains accessible.

## Step 5: Enroll Client Devices

Walk the user through each device platform they are enrolling:

### Android (Phone / Tablet)

1. Open the **1Password** app on the device, download `<cn>.p12`, and copy `p12_passphrase` (or run `opca cert export <cn> --out-p12 ./<cn>.p12 --non-interactive --json`, which follows `DestVault` and reuses saved `p12_passphrase`).
2. Open **Settings -> Security & privacy -> More security settings -> Encryption & credentials -> Install a certificate -> VPN & app user certificate**.
3. Select `<cn>.p12`, paste `p12_passphrase`, and name the credential.
4. Open the **Home Assistant Companion App** and pick the installed certificate when prompted on connection.
5. Delete the downloaded `.p12` file from device storage.

### Android Watch (Wear OS)

Wear OS does not share the phone's credential store and cannot sync certs from the phone app:

1. Export or transfer `<cn>.p12` so it is accessible during watch onboarding (e.g., via phone/watch prompt or `adb push`).
2. Open the **Home Assistant Companion App on Wear OS**; during onboarding, supply `<cn>.p12` and `p12_passphrase` when prompted (to replace a cert later, log out of the Wear OS app to re-run onboarding).
3. Delete temporary `.p12` files after import.
4. **Legacy Wear OS fallback** — if the watch fails with `SecretKeyFactory not available` on modern AES-256 `.p12` bundles, re-bundle with OpenSSL `-legacy` and clean up temp files immediately:
   ```bash
   opca cert export <cn> --include-key --fullchain --out-dir ./tmp-watch --non-interactive --json
   openssl pkcs12 -export -legacy \
     -inkey ./tmp-watch/<cn>.key.pem \
     -in ./tmp-watch/<cn>.crt.pem \
     -certfile ./ha-clients-ca.pem \
     -out ./<cn>-legacy.p12
   rm -rf ./tmp-watch
   ```

### iPhone / iPad (iOS)

1. Open the **1Password** app, save `<cn>.p12` to Files (or export with `opca cert export <cn> --out-p12 ./<cn>.p12 --non-interactive --json` and AirDrop it), and copy `p12_passphrase`.
2. Open the **Home Assistant Companion App** -> **Settings -> Companion App -> \<your server\> -> Client Certificate**, choose `<cn>.p12`, and paste `p12_passphrase`.
3. *(Optional, for Safari)*: tap `<cn>.p12` in Files and install the profile under **Settings -> General -> VPN & Device Management**.
4. Delete `<cn>.p12` from Files once imported.

Completion criterion: every enrolled device connects over Nabu Casa remote URL with mTLS active, and temporary `.p12`/PEM files are removed.

## Step 6: Renewal & Lost-Device Recovery

- **Renew before expiry** (`opca cert renew` automatically inherits `--dest-vault`, `--store-p12`, and saved `p12_passphrase` and updates the `.p12` in 1Password):
  ```bash
  opca cert renew <cn> --ttl 365d --revoke-old --non-interactive --json
  ```
- **Lost or stolen device**: Home Assistant's `ssl_peer_certificate` checks against the CA chain without automatic CRL enforcement. Revoke the `ha-clients` Intermediate CA, create a replacement Intermediate CA, update `/ssl/ha-clients-ca.pem` on Home Assistant, and re-issue `.p12` bundles for remaining devices:
  ```bash
  opca ca revoke ha-clients --reason key-compromise --update-crl --non-interactive --json
  ```
