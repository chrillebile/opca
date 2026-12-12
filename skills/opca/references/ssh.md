# OpenSSH CA & KRL Reference

Pass `--non-interactive --json` on all commands.

## User & Host CAs

- **Create separate User and Host CAs** (stored in `--ssh-vault`):
  ```bash
  opca ssh ca init <name> --role user --ssh-vault SSH-CA --non-interactive --json
  opca ssh ca init <name> --role host --ssh-vault SSH-CA --non-interactive --json
  ```
  Supported key types: `ed25519` (default), `ecdsa-p256`, `ecdsa-p384`, `rsa-4096`.
- **Print `sshd_config` / `known_hosts` snippets**:
  ```bash
  opca ssh ca snippet <name> --pattern "*.internal" --non-interactive --json
  ```

## Signing, Issuing & SSH Agent Integration

- **Sign an existing public key** (local `.pub` file or 1Password `op://...` ref):
  ```bash
  opca ssh sign --ca <user-ca> --pub-key ~/.ssh/id_ed25519.pub \
    --principals alice,deploy --key-id "alice@example.com" --ttl 8h \
    --out ~/.ssh/id_ed25519-cert.pub --non-interactive --json

  opca ssh sign --ca <user-ca> --pub-key "op://Personal/Laptop SSH Key/public key" \
    --principals alice --ttl 8h --out ~/.ssh/laptop-cert.pub --non-interactive --json
  ```
- **Generate + sign a new keypair** (use `--native-ssh-item` for 1Password SSH Agent compatibility; requires `role=user` and `ed25519` or `rsa-4096`):
  ```bash
  opca ssh issue --ca <user-ca> --principals alice --key-id "alice@example.com" --ttl 8h \
    --native-ssh-item --dest-vault App-Secrets --out-dir ~/.ssh --non-interactive --json
  ```
  Useful critical options & extensions: `--force-command`, `--source-address`, `--extensions`, `--no-default-extensions`.
- **Reusable login profiles** (`ssh_profiles` in `~/.config/opca/config.yaml`):
  ```bash
  opca ssh login --list --non-interactive --json
  opca ssh login <profile> --non-interactive --json
  ```

## Revocation & Binary KRL (`PROTOCOL.krl`)

- Revoke a user or host cert and rebuild the binary KRL immediately:
  ```bash
  opca ssh cert revoke <serial-or-keyid> --reason key-compromise --update-krl --non-interactive --json
  ```
- Generate or export `revoked.krl`:
  ```bash
  opca ssh krl generate --ca <name> --out ./revoked.krl --non-interactive --json
  opca ssh krl export --ca <name> --out ./revoked.krl --non-interactive --json
  ```
