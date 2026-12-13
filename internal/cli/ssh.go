package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/chrillebile/opca/internal/ca"
	"github.com/chrillebile/opca/internal/fsutil"
	"github.com/chrillebile/opca/internal/service"
	"github.com/chrillebile/opca/internal/sshca"
	"github.com/chrillebile/opca/internal/store"
	"github.com/spf13/cobra"
)

func newSSHCmd(rt *appRuntime) *cobra.Command {
	sshCmd := &cobra.Command{
		Use:   "ssh",
		Short: "Manage OpenSSH User and Host Certificate Authorities, certificates, and KRLs",
	}

	sshCmd.AddCommand(
		newSSHCACmd(rt),
		newSSHSignCmd(rt),
		newSSHIssueCmd(rt),
		newSSHLoginCmd(rt),
		newSSHCertCmd(rt),
		newSSHKRLCmd(rt),
	)
	return sshCmd
}

func newSSHCACmd(rt *appRuntime) *cobra.Command {
	caCmd := &cobra.Command{
		Use:   "ca",
		Short: "Manage OpenSSH User and Host CAs",
	}
	caCmd.AddCommand(
		newSSHCAInitCmd(rt),
		newSSHCAListCmd(rt),
		newSSHCAExportCmd(rt),
		newSSHCASnippetCmd(rt),
	)
	return caCmd
}

func newSSHCAInitCmd(rt *appRuntime) *cobra.Command {
	var (
		roleStr    string
		keyTypeStr string
	)
	cmd := &cobra.Command{
		Use:   "init <name>",
		Short: "Create a new OpenSSH User or Host CA in 1Password",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			role, err := sshca.ParseRole(roleStr)
			if err != nil {
				return err
			}
			kt, err := sshca.ParseKeyType(keyTypeStr)
			if err != nil {
				return err
			}
			res, err := svc.InitSSHCA(cmd.Context(), service.InitSSHCARequest{
				Name:    args[0],
				Vault:   rt.sshVault(cfg, ""),
				Role:    role,
				KeyType: kt,
			})
			if err != nil {
				return err
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, res)
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Initialized OpenSSH %s CA %q in vault %q\n", res.Record.Role, res.Record.Name, res.Record.VaultName)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Key Type:     %s\n", res.Record.KeyType)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Fingerprint:  %s\n", res.Record.FingerprintSHA256)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Public Key:   %s", res.Record.PublicKey)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Key Ref:      %s\n", res.KeyRef)
			return nil
		},
	}
	cmd.Flags().StringVar(&roleStr, "role", string(sshca.RoleUser), "CA role: user or host")
	cmd.Flags().StringVar(&keyTypeStr, "key-type", string(sshca.KeyTypeEd25519), "Key type: ed25519, ecdsa-p256, ecdsa-p384, rsa-4096")
	return cmd
}

func newSSHCAListCmd(rt *appRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List OpenSSH CAs",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			cas, err := svc.ListSSHCAs(cmd.Context(), rt.sshVault(cfg, ""))
			if err != nil {
				return err
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, cas)
			}
			if len(cas) == 0 {
				_, _ = fmt.Fprintln(rt.deps.Out, "No OpenSSH CAs found.")
				return nil
			}
			rows := make([][]string, 0, len(cas))
			for _, c := range cas {
				rows = append(rows, []string{
					c.Name,
					c.Role,
					c.KeyType,
					c.FingerprintSHA256,
					c.VaultName,
				})
			}
			printTable(rt.deps.Out, []string{"NAME", "ROLE", "KEY TYPE", "FINGERPRINT", "VAULT"}, rows)
			return nil
		},
	}
}

func newSSHCAExportCmd(rt *appRuntime) *cobra.Command {
	var (
		out   string
		force bool
	)
	cmd := &cobra.Command{
		Use:   "export <name>",
		Short: "Export an OpenSSH CA public key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			rec, err := svc.GetSSHCA(cmd.Context(), rt.sshVault(cfg, ""), args[0])
			if err != nil {
				return err
			}
			if out == "" {
				_, err = fmt.Fprint(rt.deps.Out, rec.PublicKey)
				return err
			}
			if err := fsutil.WriteFileAtomic(out, []byte(rec.PublicKey), 0o644, force); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Wrote %s\n", out)
			return nil
		},
	}
	cmd.Flags().StringVar(&out, "out", "", "Output public key path (prints to stdout if omitted)")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output file")
	return cmd
}

func newSSHCASnippetCmd(rt *appRuntime) *cobra.Command {
	var pattern string
	cmd := &cobra.Command{
		Use:   "snippet <name>",
		Short: "Print ready-to-use sshd_config / known_hosts configuration snippets",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			rec, err := svc.GetSSHCA(cmd.Context(), rt.sshVault(cfg, ""), args[0])
			if err != nil {
				return err
			}
			role, err := sshca.ParseRole(rec.Role)
			if err != nil {
				return err
			}
			if role == sshca.RoleHost && pattern != "*" {
				_, _ = fmt.Fprint(rt.deps.Out, sshca.FormatKnownHosts(pattern, rec.PublicKey))
				return nil
			}
			_, _ = fmt.Fprint(rt.deps.Out, sshca.FormatSSHDConfig(rec.Name, role, rec.PublicKey))
			return nil
		},
	}
	cmd.Flags().StringVar(&pattern, "pattern", "*", "Host pattern for host CA @cert-authority line")
	return cmd
}

func newSSHSignCmd(rt *appRuntime) *cobra.Command {
	var (
		caName        string
		pubKeyPath    string
		principals    []string
		keyID         string
		ttlStr        string
		extensions    []string
		noDefaultExt  bool
		forceCommand  string
		sourceAddress []string
		hosts         []string
		destVault     string
		allowWeakKey  bool
		out           string
		force         bool
	)

	cmd := &cobra.Command{
		Use:   "sign",
		Short: "Sign an existing SSH public key (.pub) with an OpenSSH CA",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			if caName == "" {
				caName = cfg.DefaultSSHUserCA
			}
			if caName == "" {
				return fmt.Errorf("--ca is required")
			}
			pubBytes, from1P, err := resolveSSHPubKey(cmd.Context(), svc, pubKeyPath)
			if err != nil {
				return err
			}
			_ = from1P
			weakWarn, err := sshca.CheckPublicKeyBytesStrength(pubBytes)
			if err != nil {
				return err
			}
			approvedWeakKey, err := rt.confirmWeakKeyApproval(weakWarn, allowWeakKey)
			if err != nil {
				return err
			}
			var ttl time.Duration
			if ttlStr != "" {
				ttl, err = ca.ParseTTL(ttlStr)
				if err != nil {
					return err
				}
			}

			res, err := svc.SignSSHKey(cmd.Context(), service.SignSSHRequest{
				Vault:               rt.sshVault(cfg, ""),
				DestVault:           destVault,
				CAName:              caName,
				PublicKeyBytes:      pubBytes,
				KeyID:               keyID,
				Principals:          principals,
				TTL:                 ttl,
				Extensions:          extensions,
				NoDefaultExtensions: noDefaultExt,
				ForceCommand:        forceCommand,
				SourceAddress:       sourceAddress,
				Hosts:               hosts,
				AllowWeakKey:        approvedWeakKey,
			})
			if err != nil {
				return err
			}

			if out != "" {
				if err := fsutil.WriteFileAtomic(out, []byte(res.CertAuthorized), 0o644, force); err != nil {
					return err
				}
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, res)
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Signed SSH %s certificate (serial %s, principals: %s, valid until: %s)\n",
				res.Record.Role, res.Record.Serial, strings.Join(res.Record.Principals, ","), formatDate(res.Record.ValidBefore))
			_, _ = fmt.Fprintf(rt.deps.Out, "  Cert Ref:     %s\n", res.CertRef)
			if out != "" {
				_, _ = fmt.Fprintf(rt.deps.Out, "  Wrote Cert:   %s\n", out)
			} else {
				_, _ = fmt.Fprint(rt.deps.Out, res.CertAuthorized)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&caName, "ca", "", "SSH CA name")
	cmd.Flags().StringVar(&pubKeyPath, "pub-key", "", "Path to SSH public key file or op:// secret ref (required)")
	cmd.Flags().StringSliceVar(&principals, "principals", nil, "Comma-separated or repeated valid principals (required)")
	cmd.Flags().StringVar(&keyID, "key-id", "", "Certificate Key ID (defaults to key comment or first principal)")
	cmd.Flags().StringVar(&ttlStr, "ttl", "", "Validity duration (defaults to 8h for user, 90d for host)")
	cmd.Flags().StringSliceVar(&extensions, "extensions", nil, "Additional SSH certificate extensions")
	cmd.Flags().BoolVar(&noDefaultExt, "no-default-extensions", false, "Do not add standard OpenSSH user extensions (permit-pty, etc.)")
	cmd.Flags().StringVar(&forceCommand, "force-command", "", "Critical option: force-command")
	cmd.Flags().StringSliceVar(&sourceAddress, "source-address", nil, "Critical option: allowed CIDR source addresses")
	cmd.Flags().StringSliceVar(&hosts, "host", nil, "Optional SSH host bookmark(s) for 1Password (e.g. user@host, ssh:user@host, or ssh://user@host)")
	cmd.Flags().StringVar(&destVault, "dest-vault", "", "Optional destination vault for the certificate record")
	cmd.Flags().BoolVar(&allowWeakKey, "allow-weak-key", false, "Approve signing a weak or non-standard SSH public key")
	cmd.Flags().StringVar(&out, "out", "", "Write signed certificate (.pub) to file")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output file")
	_ = cmd.MarkFlagRequired("pub-key")
	_ = cmd.MarkFlagRequired("principals")
	return cmd
}

func newSSHIssueCmd(rt *appRuntime) *cobra.Command {
	var (
		caName        string
		keyTypeStr    string
		principals    []string
		keyID         string
		ttlStr        string
		extensions    []string
		noDefaultExt  bool
		forceCommand  string
		sourceAddress []string
		hosts         []string
		destVault     string
		outDir        string
		force         bool
		nativeSSHItem bool
	)

	cmd := &cobra.Command{
		Use:   "issue",
		Short: "Generate an SSH keypair and issue a signed SSH certificate",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			if caName == "" {
				caName = cfg.DefaultSSHUserCA
			}
			if caName == "" {
				return fmt.Errorf("--ca is required")
			}
			kt, err := sshca.ParseKeyType(keyTypeStr)
			if err != nil {
				return err
			}
			var ttl time.Duration
			if ttlStr != "" {
				ttl, err = ca.ParseTTL(ttlStr)
				if err != nil {
					return err
				}
			}

			res, err := svc.IssueSSHCert(cmd.Context(), service.IssueSSHRequest{
				Vault:               rt.sshVault(cfg, ""),
				DestVault:           destVault,
				CAName:              caName,
				KeyType:             kt,
				KeyID:               keyID,
				Principals:          principals,
				TTL:                 ttl,
				Extensions:          extensions,
				NoDefaultExtensions: noDefaultExt,
				ForceCommand:        forceCommand,
				SourceAddress:       sourceAddress,
				Hosts:               hosts,
				NativeSSHItem:       nativeSSHItem,
			})
			if err != nil {
				return err
			}
			defer clear(res.PrivateKeyPEM)

			if outDir != "" {
				base := "id_" + fsutil.SafeFileBase(res.Record.KeyID)
				keyPath := filepath.Join(outDir, base)
				pubPath := filepath.Join(outDir, base+".pub")
				certPath := filepath.Join(outDir, base+"-cert.pub")
				if err := fsutil.WriteFileAtomic(keyPath, res.PrivateKeyPEM, 0o600, force); err != nil {
					return err
				}
				if err := fsutil.WriteFileAtomic(pubPath, []byte(res.PublicKey), 0o644, force); err != nil {
					return err
				}
				if err := fsutil.WriteFileAtomic(certPath, []byte(res.CertAuthorized), 0o644, force); err != nil {
					return err
				}
			}

			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, res)
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Issued SSH %s keypair + certificate %q in vault %q\n",
				res.Record.Role, res.Record.KeyID, res.Record.VaultName)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Serial:       %s\n", res.Record.Serial)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Principals:   %s\n", strings.Join(res.Record.Principals, ","))
			_, _ = fmt.Fprintf(rt.deps.Out, "  Valid Until:  %s\n", formatDate(res.Record.ValidBefore))
			if res.Record.NativeSSHItem {
				_, _ = fmt.Fprintf(rt.deps.Out, "  Item Type:    1Password SSH Key (SSH Agent compatible)\n")
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "  Key Ref:      %s\n", res.KeyRef)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Cert Ref:     %s\n", res.CertRef)
			if outDir != "" {
				_, _ = fmt.Fprintf(rt.deps.Out, "  Wrote Dir:    %s\n", outDir)
			}
			if res.Record.NativeSSHItem {
				base := "id_" + fsutil.SafeFileBase(res.Record.KeyID)
				pubHint := filepath.Join("~/.ssh", base+".pub")
				certHint := filepath.Join("~/.ssh", base+"-cert.pub")
				if outDir != "" {
					pubHint = filepath.Join(outDir, base+".pub")
					certHint = filepath.Join(outDir, base+"-cert.pub")
				}
				_, _ = fmt.Fprintf(rt.deps.Out, "\n# Pair with 1Password SSH Agent in ~/.ssh/config:\n%s",
					sshca.FormatSSHClientConfig("*", pubHint, certHint))
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&caName, "ca", "", "SSH CA name")
	cmd.Flags().StringVar(&keyTypeStr, "key-type", string(sshca.KeyTypeEd25519), "Key type: ed25519, ecdsa-p256, ecdsa-p384, rsa-4096")
	cmd.Flags().StringSliceVar(&principals, "principals", nil, "Valid principals (required)")
	cmd.Flags().StringVar(&keyID, "key-id", "", "Certificate Key ID (defaults to first principal)")
	cmd.Flags().StringVar(&ttlStr, "ttl", "", "Validity duration (defaults to 8h for user, 90d for host)")
	cmd.Flags().StringSliceVar(&extensions, "extensions", nil, "Additional SSH extensions")
	cmd.Flags().BoolVar(&noDefaultExt, "no-default-extensions", false, "Omit default user extensions")
	cmd.Flags().StringVar(&forceCommand, "force-command", "", "Critical option: force-command")
	cmd.Flags().StringSliceVar(&sourceAddress, "source-address", nil, "Critical option: allowed source CIDRs")
	cmd.Flags().StringSliceVar(&hosts, "host", nil, "Optional SSH host bookmark(s) for 1Password (e.g. user@host, ssh:user@host, or ssh://user@host)")
	cmd.Flags().StringVar(&destVault, "dest-vault", "", "Optional destination vault for the issued keypair + cert")
	cmd.Flags().StringVar(&outDir, "out-dir", "", "Write private key (0600), public key, and cert to directory")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing files")
	cmd.Flags().BoolVar(&nativeSSHItem, "native-ssh-item", false, "Store issued user Ed25519/RSA key as a native 1Password SSH Key item (SSH Agent compatible)")
	_ = cmd.MarkFlagRequired("principals")
	return cmd
}

func newSSHCertCmd(rt *appRuntime) *cobra.Command {
	certCmd := &cobra.Command{
		Use:   "cert",
		Short: "List, inspect, export, and revoke OpenSSH certificates",
	}
	certCmd.AddCommand(
		newSSHCertListCmd(rt),
		newSSHCertShowCmd(rt),
		newSSHCertExportCmd(rt),
		newSSHCertRevokeCmd(rt),
	)
	return certCmd
}

func newSSHCertListCmd(rt *appRuntime) *cobra.Command {
	var (
		caName string
		role   string
		status string
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List issued OpenSSH certificates",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			now := svc.Now()
			certs, err := svc.ListSSHCerts(cmd.Context(), rt.sshVault(cfg, ""), store.SSHCertFilter{
				CAName: caName,
				Role:   role,
				Status: status,
				Now:    now,
			})
			if err != nil {
				return err
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, certs)
			}
			if len(certs) == 0 {
				_, _ = fmt.Fprintln(rt.deps.Out, "No OpenSSH certificates found.")
				return nil
			}
			rows := make([][]string, 0, len(certs))
			for _, c := range certs {
				rows = append(rows, []string{
					c.KeyID,
					c.Serial,
					c.Role,
					strings.Join(c.Principals, ","),
					c.CAName,
					certEffectiveStatus(string(c.Status), c.ValidBefore, now),
					formatDate(c.ValidBefore),
				})
			}
			printTable(rt.deps.Out, []string{"KEY ID", "SERIAL", "ROLE", "PRINCIPALS", "CA", "STATUS", "VALID UNTIL"}, rows)
			return nil
		},
	}
	cmd.Flags().StringVar(&caName, "ca", "", "Filter by SSH CA name")
	cmd.Flags().StringVar(&role, "role", "", "Filter by role: user or host")
	cmd.Flags().StringVar(&status, "status", "", "Filter by status: active, revoked, expired")
	return cmd
}

func newSSHCertShowCmd(rt *appRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "show <serial-or-keyid>",
		Short: "Show details of an OpenSSH certificate",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			rec, err := svc.GetSSHCert(cmd.Context(), rt.sshVault(cfg, ""), args[0])
			if err != nil {
				return err
			}
			defer clear(rec.PrivateKeyPEM)
			hasKey := len(rec.PrivateKeyPEM) > 0
			rec.PrivateKeyPEM = nil

			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, rec)
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Key ID:        %s\n", rec.KeyID)
			_, _ = fmt.Fprintf(rt.deps.Out, "Serial:        %s\n", rec.Serial)
			_, _ = fmt.Fprintf(rt.deps.Out, "Role:          %s\n", rec.Role)
			_, _ = fmt.Fprintf(rt.deps.Out, "Principals:    %s\n", strings.Join(rec.Principals, ", "))
			_, _ = fmt.Fprintf(rt.deps.Out, "SSH CA:        %s\n", rec.CAName)
			_, _ = fmt.Fprintf(rt.deps.Out, "Status:        %s\n", certEffectiveStatus(string(rec.Status), rec.ValidBefore, svc.Now()))
			_, _ = fmt.Fprintf(rt.deps.Out, "Valid After:   %s\n", formatDate(rec.ValidAfter))
			_, _ = fmt.Fprintf(rt.deps.Out, "Valid Before:  %s\n", formatDate(rec.ValidBefore))
			_, _ = fmt.Fprintf(rt.deps.Out, "Fingerprint:   %s\n", rec.FingerprintSHA256)
			if rec.NativeSSHItem {
				_, _ = fmt.Fprintf(rt.deps.Out, "Item Type:     1Password SSH Key (SSH Agent compatible)\n")
			}
			if len(rec.Hosts) > 0 {
				_, _ = fmt.Fprintf(rt.deps.Out, "Hosts:         %s\n", strings.Join(rec.Hosts, ", "))
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Cert Ref:      %s\n", store.SecretRef(rec.VaultName, rec.ItemTitle, "certificate"))
			if hasKey {
				_, _ = fmt.Fprintf(rt.deps.Out, "Key Ref:       %s\n", store.SecretRef(rec.VaultName, rec.ItemTitle, "private_key"))
			}
			return nil
		},
	}
}

func newSSHCertExportCmd(rt *appRuntime) *cobra.Command {
	var (
		includeKey bool
		outDir     string
		force      bool
	)
	cmd := &cobra.Command{
		Use:   "export <serial-or-keyid>",
		Short: "Export an OpenSSH certificate (and optional private key)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			rec, err := svc.GetSSHCert(cmd.Context(), rt.sshVault(cfg, ""), args[0])
			if err != nil {
				return err
			}
			defer clear(rec.PrivateKeyPEM)

			if outDir == "" {
				if includeKey {
					return fmt.Errorf("--include-key requires --out-dir")
				}
				_, err = fmt.Fprint(rt.deps.Out, rec.CertAuthorized)
				return err
			}
			base := "id_" + fsutil.SafeFileBase(rec.KeyID)
			certPath := filepath.Join(outDir, base+"-cert.pub")
			if err := fsutil.WriteFileAtomic(certPath, []byte(rec.CertAuthorized), 0o644, force); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Wrote %s\n", certPath)

			if includeKey {
				if len(rec.PrivateKeyPEM) == 0 {
					return fmt.Errorf("SSH certificate %s has no stored private key", rec.Serial)
				}
				keyPath := filepath.Join(outDir, base)
				if err := fsutil.WriteFileAtomic(keyPath, rec.PrivateKeyPEM, 0o600, force); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(rt.deps.Out, "Wrote %s (0600)\n", keyPath)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&includeKey, "include-key", false, "Also export private key (0600; requires --out-dir)")
	cmd.Flags().StringVar(&outDir, "out-dir", "", "Directory to write exported files")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output files")
	return cmd
}

func newSSHCertRevokeCmd(rt *appRuntime) *cobra.Command {
	var (
		reason    string
		updateKRL bool
	)
	cmd := &cobra.Command{
		Use:   "revoke <serial-or-keyid>",
		Short: "Revoke an OpenSSH certificate",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			res, err := svc.RevokeSSHCert(cmd.Context(), service.RevokeSSHRequest{
				Vault:     rt.sshVault(cfg, ""),
				Query:     args[0],
				Reason:    reason,
				UpdateKRL: updateKRL,
			})
			if err != nil {
				return err
			}
			if res.DestWarning != "" {
				_, _ = fmt.Fprintf(rt.deps.Err, "warning: %s\n", res.DestWarning)
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, res)
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Revoked SSH certificate %q (serial %s)\n", res.Record.KeyID, res.Record.Serial)
			if res.KRL != nil {
				_, _ = fmt.Fprintf(rt.deps.Out, "Rebuilt SSH KRL v%d for CA %q (%d revoked cert(s))\n", res.KRL.Version, res.KRL.CAName, res.KRL.RevokedCount)
			} else {
				_, _ = fmt.Fprintf(rt.deps.Out, "Run `opca ssh krl generate --ca %s` to rebuild the KRL.\n", res.Record.CAName)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "revoked", "Revocation reason note")
	cmd.Flags().BoolVar(&updateKRL, "update-krl", false, "Rebuild and store the CA's KRL immediately")
	return cmd
}

func newSSHLoginCmd(rt *appRuntime) *cobra.Command {
	var (
		listOnly       bool
		ttlOverride    string
		principalsOver []string
		outOverride    string
		hostPattern    string
		allowWeakKey   bool
	)

	cmd := &cobra.Command{
		Use:   "login [profile]",
		Short: "Issue a short-lived OpenSSH certificate from a named profile in config.yaml",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, _, err := rt.loadConfig()
			if err != nil {
				return err
			}

			if listOnly {
				names := make([]string, 0, len(cfg.SSHProfiles))
				for k := range cfg.SSHProfiles {
					names = append(names, k)
				}
				slices.Sort(names)
				if rt.flags.JSON {
					return writeJSON(rt.deps.Out, cfg.SSHProfiles)
				}
				if len(names) == 0 {
					_, _ = fmt.Fprintln(rt.deps.Out, "No ssh_profiles configured in config.yaml.")
					return nil
				}
				rows := make([][]string, 0, len(names))
				for _, n := range names {
					p := cfg.SSHProfiles[n]
					rows = append(rows, []string{
						n,
						dashIfEmpty(p.CA),
						strings.Join(p.Principals, ","),
						dashIfEmpty(p.TTL),
						dashIfEmpty(p.PubKey),
						dashIfEmpty(p.Out),
					})
				}
				printTable(rt.deps.Out, []string{"PROFILE", "CA", "PRINCIPALS", "TTL", "PUB KEY", "OUT"}, rows)
				return nil
			}

			if len(cfg.SSHProfiles) == 0 {
				return fmt.Errorf("no ssh_profiles configured in config.yaml")
			}

			var profileName string
			if len(args) == 1 {
				profileName = strings.TrimSpace(args[0])
			} else if len(cfg.SSHProfiles) == 1 {
				for k := range cfg.SSHProfiles {
					profileName = k
				}
			} else {
				names := make([]string, 0, len(cfg.SSHProfiles))
				for k := range cfg.SSHProfiles {
					names = append(names, k)
				}
				slices.Sort(names)
				return fmt.Errorf("specify a profile name (configured: %s)", strings.Join(names, ", "))
			}

			prof, ok := cfg.SSHProfiles[profileName]
			if !ok {
				return fmt.Errorf("unknown SSH profile %q", profileName)
			}

			caName := strings.TrimSpace(prof.CA)
			if caName == "" {
				caName = cfg.DefaultSSHUserCA
			}
			if caName == "" {
				return fmt.Errorf("SSH profile %q has no ca set and default_ssh_user_ca is unset", profileName)
			}
			if strings.TrimSpace(prof.PubKey) == "" {
				return fmt.Errorf("SSH profile %q is missing pub_key", profileName)
			}

			principals := prof.Principals
			if len(principalsOver) > 0 {
				principals = principalsOver
			}
			if len(principals) == 0 {
				return fmt.Errorf("SSH profile %q has no principals (pass --principals)", profileName)
			}

			ttlStr := strings.TrimSpace(prof.TTL)
			if strings.TrimSpace(ttlOverride) != "" {
				ttlStr = strings.TrimSpace(ttlOverride)
			}
			var ttl time.Duration
			if ttlStr != "" {
				ttl, err = ca.ParseTTL(ttlStr)
				if err != nil {
					return err
				}
			}

			svc, _, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			pubBytes, from1P, err := resolveSSHPubKey(cmd.Context(), svc, prof.PubKey)
			if err != nil {
				return err
			}
			weakWarn, err := sshca.CheckPublicKeyBytesStrength(pubBytes)
			if err != nil {
				return err
			}
			approvedWeakKey, err := rt.confirmWeakKeyApproval(weakWarn, allowWeakKey)
			if err != nil {
				return err
			}

			res, err := svc.SignSSHKey(cmd.Context(), service.SignSSHRequest{
				Vault:               rt.sshVault(cfg, prof.Vault),
				CAName:              caName,
				PublicKeyBytes:      pubBytes,
				KeyID:               prof.KeyID,
				Principals:          principals,
				TTL:                 ttl,
				Extensions:          prof.Extensions,
				NoDefaultExtensions: prof.NoDefaultExt,
				ForceCommand:        prof.ForceCommand,
				SourceAddress:       prof.SourceAddress,
				Hosts:               prof.Hosts,
				AllowWeakKey:        approvedWeakKey,
			})
			if err != nil {
				return err
			}

			certPath := strings.TrimSpace(outOverride)
			if certPath == "" {
				certPath = strings.TrimSpace(prof.Out)
			}
			if certPath == "" {
				home, _ := os.UserHomeDir()
				certPath = filepath.Join(home, ".ssh", "opca_"+fsutil.SafeFileBase(profileName)+"-cert.pub")
			} else {
				certPath = expandHomePath(certPath)
			}
			if err := fsutil.WriteFileAtomic(certPath, []byte(res.CertAuthorized), 0o644, true); err != nil {
				return err
			}

			var pubOutPath string
			if from1P {
				if strings.HasSuffix(certPath, "-cert.pub") {
					pubOutPath = strings.TrimSuffix(certPath, "-cert.pub") + ".pub"
				} else {
					pubOutPath = certPath + ".pub"
				}
				cleanPub := strings.TrimSpace(string(pubBytes)) + "\n"
				if err := fsutil.WriteFileAtomic(pubOutPath, []byte(cleanPub), 0o644, true); err != nil {
					return err
				}
			}

			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, struct {
					Profile  string                 `json:"profile"`
					Result   *service.SSHCertResult `json:"result"`
					CertPath string                 `json:"cert_path"`
					PubPath  string                 `json:"pub_path,omitempty"`
				}{
					Profile:  profileName,
					Result:   res,
					CertPath: certPath,
					PubPath:  pubOutPath,
				})
			}

			_, _ = fmt.Fprintf(rt.deps.Out, "Logged in with profile %q (serial %s, principals: %s, valid until: %s)\n",
				profileName, res.Record.Serial, strings.Join(res.Record.Principals, ","), formatDate(res.Record.ValidBefore))
			_, _ = fmt.Fprintf(rt.deps.Out, "  Wrote Cert:   %s\n", certPath)
			if pubOutPath != "" {
				_, _ = fmt.Fprintf(rt.deps.Out, "  Wrote Pub:    %s\n", pubOutPath)
				_, _ = fmt.Fprintf(rt.deps.Out, "\n# Pair with 1Password SSH Agent in ~/.ssh/config:\n%s",
					sshca.FormatSSHClientConfig(hostPattern, pubOutPath, certPath))
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&listOnly, "list", false, "List configured SSH login profiles")
	cmd.Flags().StringVar(&ttlOverride, "ttl", "", "Override profile TTL")
	cmd.Flags().StringSliceVar(&principalsOver, "principals", nil, "Override profile principals")
	cmd.Flags().StringVar(&outOverride, "out", "", "Override output -cert.pub path")
	cmd.Flags().StringVar(&hostPattern, "host-pattern", "*", "Host pattern for SSH config snippet when using an op:// public key")
	cmd.Flags().BoolVar(&allowWeakKey, "allow-weak-key", false, "Approve signing a weak or non-standard SSH public key")
	return cmd
}

func resolveSSHPubKey(ctx context.Context, svc *service.Service, raw string) ([]byte, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "op://") {
		val, err := svc.ResolveSecret(ctx, trimmed)
		if err != nil {
			return nil, true, err
		}
		return []byte(val), true, nil
	}
	path := expandHomePath(trimmed)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("read public key %q: %w", path, err)
	}
	return data, false, nil
}

func expandHomePath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if trimmed == "~" {
				return home
			}
			return filepath.Join(home, trimmed[2:])
		}
	}
	return trimmed
}

func newSSHKRLCmd(rt *appRuntime) *cobra.Command {
	krlCmd := &cobra.Command{
		Use:   "krl",
		Short: "Generate and export OpenSSH Key Revocation Lists (KRL)",
	}
	krlCmd.AddCommand(
		newSSHKRLGenerateCmd(rt),
		newSSHKRLExportCmd(rt),
	)
	return krlCmd
}

func newSSHKRLGenerateCmd(rt *appRuntime) *cobra.Command {
	var (
		caName  string
		comment string
		out     string
		force   bool
	)
	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Generate and store an OpenSSH binary KRL for an SSH CA",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			if caName == "" {
				caName = cfg.DefaultSSHUserCA
			}
			if caName == "" {
				return fmt.Errorf("--ca is required")
			}
			rec, err := svc.GenerateKRL(cmd.Context(), service.GenerateKRLRequest{
				Vault:   rt.sshVault(cfg, ""),
				CAName:  caName,
				Comment: comment,
			})
			if err != nil {
				return err
			}
			if out != "" {
				if err := fsutil.WriteFileAtomic(out, rec.KRLBytes, 0o644, force); err != nil {
					return err
				}
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, rec)
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Generated SSH KRL v%d for CA %q (%d revoked cert(s))\n",
				rec.Version, rec.CAName, rec.RevokedCount)
			if out != "" {
				_, _ = fmt.Fprintf(rt.deps.Out, "  Wrote KRL: %s\n", out)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&caName, "ca", "", "SSH CA name")
	cmd.Flags().StringVar(&comment, "comment", "", "Optional comment embedded in KRL header")
	cmd.Flags().StringVar(&out, "out", "", "Write binary KRL to file")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output file")
	return cmd
}

func newSSHKRLExportCmd(rt *appRuntime) *cobra.Command {
	var (
		caName string
		out    string
		force  bool
	)
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export the stored binary OpenSSH KRL for an SSH CA",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			if caName == "" {
				caName = cfg.DefaultSSHUserCA
			}
			if caName == "" {
				return fmt.Errorf("--ca is required")
			}
			rec, err := svc.GetKRL(cmd.Context(), rt.sshVault(cfg, ""), caName)
			if err != nil {
				return err
			}
			if out == "" {
				_, err = rt.deps.Out.Write(rec.KRLBytes)
				return err
			}
			if err := fsutil.WriteFileAtomic(out, rec.KRLBytes, 0o644, force); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Wrote %s\n", out)
			return nil
		},
	}
	cmd.Flags().StringVar(&caName, "ca", "", "SSH CA name")
	cmd.Flags().StringVar(&out, "out", "", "Output binary KRL file path")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output file")
	return cmd
}
