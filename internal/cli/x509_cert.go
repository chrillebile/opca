package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/chrillebile/opca/internal/ca"
	"github.com/chrillebile/opca/internal/fsutil"
	"github.com/chrillebile/opca/internal/service"
	"github.com/chrillebile/opca/internal/store"
	"github.com/spf13/cobra"
)

func newCertCmd(rt *appRuntime) *cobra.Command {
	certCmd := &cobra.Command{
		Use:   "cert",
		Short: "Issue, sign, list, inspect, export, renew, and revoke X.509 certificates",
	}
	certCmd.AddCommand(
		newCertIssueCmd(rt),
		newCertSignCmd(rt),
		newCertListCmd(rt),
		newCertShowCmd(rt),
		newCertExportCmd(rt),
		newCertRenewCmd(rt),
		newCertRevokeCmd(rt),
	)
	return certCmd
}

func newCertIssueCmd(rt *appRuntime) *cobra.Command {
	var (
		caName        string
		cn            string
		org           string
		ou            string
		sansRaw       []string
		profileStr    string
		ttlStr        string
		keyTypeStr    string
		crlURLs       []string
		ocspURLs      []string
		destVault     string
		allowRootLeaf bool
		outCert       string
		outKey        string
		outChain      string
		outP12        string
		storeP12      bool
		p12Pass       string
		p12PassEnv    string
		p12EmptyPass  bool
		force         bool
	)

	cmd := &cobra.Command{
		Use:   "issue",
		Short: "Generate a keypair and issue a signed X.509 leaf certificate",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			var p12Password string
			if storeP12 || outP12 != "" {
				var pErr error
				p12Password, _, pErr = resolvePKCS12Password(cmd.Context(), cmd, svc, p12Pass, p12PassEnv, p12EmptyPass, storeP12)
				if pErr != nil {
					return pErr
				}
			}
			if caName == "" {
				caName = cfg.DefaultCA
			}
			if caName == "" {
				return fmt.Errorf("--ca is required")
			}
			profile, err := ca.ParseProfile(profileStr)
			if err != nil {
				return err
			}
			kt, err := ca.ParseKeyType(keyTypeStr)
			if err != nil {
				return err
			}
			ttl, err := ca.ParseTTL(ttlStr)
			if err != nil {
				return err
			}
			sans, err := ca.ParseSANs(sansRaw)
			if err != nil {
				return err
			}

			res, err := svc.IssueX509Cert(cmd.Context(), service.IssueCertRequest{
				Vault:                 rt.caVault(cfg, ""),
				DestVault:             destVault,
				AllowRootLeaf:         allowRootLeaf,
				CAName:                caName,
				CommonName:            cn,
				Organization:          org,
				OrganizationalUnit:    ou,
				KeyType:               kt,
				Profile:               profile,
				SANs:                  sans,
				TTL:                   ttl,
				CRLDistributionPoints: crlURLs,
				OCSPServers:           ocspURLs,
				StorePKCS12:           storeP12,
				PKCS12Passphrase:      p12Password,
				PKCS12EmptyPass:       p12EmptyPass,
			})
			if err != nil {
				return err
			}
			defer clear(res.KeyPEM)
			defer clear(res.PKCS12)

			if err := writeX509Outputs(res, outCert, outKey, outChain, outP12, p12Password, force); err != nil {
				return err
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, res)
			}
			printX509CertResult(rt.deps.Out, res, outCert, outKey, outChain, outP12)
			return nil
		},
	}

	cmd.Flags().StringVar(&caName, "ca", "", "Issuing CA name (defaults to config default_ca)")
	cmd.Flags().StringVar(&cn, "cn", "", "Certificate Common Name (required)")
	cmd.Flags().StringVar(&org, "org", "", "Organization")
	cmd.Flags().StringVar(&ou, "ou", "", "Organizational Unit")
	cmd.Flags().StringSliceVar(&sansRaw, "san", nil, "Subject Alternative Names (dns:..., ip:..., email:..., uri:...)")
	cmd.Flags().StringVar(&profileStr, "profile", string(ca.ProfileServer), "Profile: server, client, mtls, code-signing")
	cmd.Flags().StringVar(&ttlStr, "ttl", "90d", "Certificate validity duration")
	cmd.Flags().StringVar(&keyTypeStr, "key-type", string(ca.KeyTypeECDSAP256), "Key type: ecdsa-p256, ecdsa-p384, ed25519, rsa-2048, rsa-4096")
	cmd.Flags().StringSliceVar(&crlURLs, "crl-url", nil, "Override CRL Distribution Point URL(s)")
	cmd.Flags().StringSliceVar(&ocspURLs, "ocsp-url", nil, "Override OCSP responder URL(s)")
	cmd.Flags().StringVar(&destVault, "dest-vault", "", "Optional destination vault for the issued cert + key")
	cmd.Flags().BoolVar(&allowRootLeaf, "allow-root-leaf", false, "Allow signing a leaf certificate directly from a Root CA")
	cmd.Flags().StringVar(&outCert, "out-cert", "", "Write certificate PEM to path")
	cmd.Flags().StringVar(&outKey, "out-key", "", "Write private key PEM (0600) to path")
	cmd.Flags().StringVar(&outChain, "out-chain", "", "Write full chain PEM to path")
	cmd.Flags().StringVar(&outP12, "out-p12", "", "Write AES-256 encrypted PKCS#12 (.p12) bundle (0600) to path")
	cmd.Flags().BoolVar(&storeP12, "store-p12", false, "Store AES-256 PKCS#12 (.p12) bundle and passphrase in 1Password (auto-generates passphrase if omitted)")
	cmd.Flags().StringVar(&p12Pass, "p12-pass", "", "Passphrase (or op:// reference) for PKCS#12")
	cmd.Flags().StringVar(&p12PassEnv, "p12-pass-env", "", "Environment variable holding PKCS#12 passphrase (or op:// reference)")
	cmd.Flags().BoolVar(&p12EmptyPass, "p12-empty-pass", false, "Allow an empty passphrase for PKCS#12")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output files")
	_ = cmd.MarkFlagRequired("cn")
	return cmd
}

func newCertSignCmd(rt *appRuntime) *cobra.Command {
	var (
		caName        string
		csrPath       string
		cn            string
		sansRaw       []string
		profileStr    string
		ttlStr        string
		crlURLs       []string
		ocspURLs      []string
		destVault     string
		allowRootLeaf bool
		allowWeakKey  bool
		outCert       string
		outChain      string
		force         bool
	)

	cmd := &cobra.Command{
		Use:   "sign",
		Short: "Sign an external PKCS#10 CSR PEM file",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			if caName == "" {
				caName = cfg.DefaultCA
			}
			if caName == "" {
				return fmt.Errorf("--ca is required")
			}
			csrBytes, err := os.ReadFile(csrPath)
			if err != nil {
				return fmt.Errorf("read CSR %q: %w", csrPath, err)
			}
			weakWarn, err := ca.CheckCSRPublicKeyStrength(csrBytes)
			if err != nil {
				return err
			}
			approvedWeakKey, err := rt.confirmWeakKeyApproval(weakWarn, allowWeakKey)
			if err != nil {
				return err
			}
			profile, err := ca.ParseProfile(profileStr)
			if err != nil {
				return err
			}
			ttl, err := ca.ParseTTL(ttlStr)
			if err != nil {
				return err
			}
			sans, err := ca.ParseSANs(sansRaw)
			if err != nil {
				return err
			}

			res, err := svc.SignCSR(cmd.Context(), service.SignCSRRequest{
				Vault:                 rt.caVault(cfg, ""),
				DestVault:             destVault,
				AllowRootLeaf:         allowRootLeaf,
				AllowWeakKey:          approvedWeakKey,
				CAName:                caName,
				CSRPEM:                csrBytes,
				CommonName:            cn,
				Profile:               profile,
				SANs:                  sans,
				HasSANOverride:        cmd.Flags().Changed("san"),
				TTL:                   ttl,
				CRLDistributionPoints: crlURLs,
				OCSPServers:           ocspURLs,
			})
			if err != nil {
				return err
			}
			if err := writeX509Outputs(res, outCert, "", outChain, "", "", force); err != nil {
				return err
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, res)
			}
			if outCert == "" && outChain == "" {
				_, _ = rt.deps.Out.Write(res.CertPEM)
			} else {
				printX509CertResult(rt.deps.Out, res, outCert, "", outChain, "")
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&caName, "ca", "", "Issuing CA name (defaults to config default_ca)")
	cmd.Flags().StringVar(&csrPath, "csr", "", "Path to PEM-encoded CSR file (required)")
	cmd.Flags().StringVar(&cn, "cn", "", "Override Common Name from CSR")
	cmd.Flags().StringSliceVar(&sansRaw, "san", nil, "Override SANs from CSR")
	cmd.Flags().StringVar(&profileStr, "profile", string(ca.ProfileServer), "Profile: server, client, mtls, code-signing")
	cmd.Flags().StringVar(&ttlStr, "ttl", "90d", "Certificate validity duration")
	cmd.Flags().StringSliceVar(&crlURLs, "crl-url", nil, "Override CRL Distribution Point URL(s)")
	cmd.Flags().StringSliceVar(&ocspURLs, "ocsp-url", nil, "Override OCSP responder URL(s)")
	cmd.Flags().StringVar(&destVault, "dest-vault", "", "Optional destination vault for the signed certificate")
	cmd.Flags().BoolVar(&allowRootLeaf, "allow-root-leaf", false, "Allow signing a leaf certificate directly from a Root CA")
	cmd.Flags().BoolVar(&allowWeakKey, "allow-weak-key", false, "Approve signing a CSR with a weak or non-standard public key")
	cmd.Flags().StringVar(&outCert, "out-cert", "", "Write certificate PEM to path")
	cmd.Flags().StringVar(&outChain, "out-chain", "", "Write full chain PEM to path")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output files")
	_ = cmd.MarkFlagRequired("csr")
	return cmd
}

func newCertListCmd(rt *appRuntime) *cobra.Command {
	var (
		caName         string
		status         string
		expiringWithin string
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List X.509 certificates",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			var within time.Duration
			if expiringWithin != "" {
				within, err = ca.ParseTTL(expiringWithin)
				if err != nil {
					return err
				}
			}
			now := svc.Now()
			certs, err := svc.ListX509Certs(cmd.Context(), rt.caVault(cfg, ""), store.X509CertFilter{
				CAName:         caName,
				Status:         status,
				ExpiringWithin: within,
				Now:            now,
			})
			if err != nil {
				return err
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, certs)
			}
			if len(certs) == 0 {
				_, _ = fmt.Fprintln(rt.deps.Out, "No X.509 certificates found.")
				return nil
			}
			rows := make([][]string, 0, len(certs))
			for _, c := range certs {
				rows = append(rows, []string{
					c.CommonName,
					shortSerial(c.Serial),
					c.Profile,
					c.CAName,
					certEffectiveStatus(string(c.Status), c.NotAfter, now),
					formatDate(c.NotAfter),
					c.VaultName,
				})
			}
			printTable(rt.deps.Out, []string{"COMMON NAME", "SERIAL", "PROFILE", "CA", "STATUS", "EXPIRES", "VAULT"}, rows)
			return nil
		},
	}

	cmd.Flags().StringVar(&caName, "ca", "", "Filter by issuing CA name")
	cmd.Flags().StringVar(&status, "status", "", "Filter by status: active, revoked, expired, expiring")
	cmd.Flags().StringVar(&expiringWithin, "expiring-within", "30d", "Threshold for --status expiring")
	return cmd
}

func newCertShowCmd(rt *appRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "show <serial-or-cn>",
		Short: "Display details of an X.509 certificate",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			rec, err := svc.GetX509Cert(cmd.Context(), rt.caVault(cfg, ""), args[0])
			if err != nil {
				return err
			}
			defer clear(rec.PrivateKeyPEM)
			hasKey := len(rec.PrivateKeyPEM) > 0
			rec.PrivateKeyPEM = nil

			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, rec)
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Common Name:   %s\n", rec.CommonName)
			_, _ = fmt.Fprintf(rt.deps.Out, "Serial:        %s\n", rec.Serial)
			_, _ = fmt.Fprintf(rt.deps.Out, "Profile:       %s\n", rec.Profile)
			_, _ = fmt.Fprintf(rt.deps.Out, "Issuer CA:     %s\n", rec.CAName)
			_, _ = fmt.Fprintf(rt.deps.Out, "SANs:          %s\n", dashIfEmpty(strings.Join(rec.SANs, ", ")))
			_, _ = fmt.Fprintf(rt.deps.Out, "Status:        %s\n", certEffectiveStatus(string(rec.Status), rec.NotAfter, svc.Now()))
			if rec.RevokedAt != nil {
				_, _ = fmt.Fprintf(rt.deps.Out, "Revoked At:    %s (%s)\n", formatDate(*rec.RevokedAt), rec.RevocationReason)
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Not Before:    %s\n", formatDate(rec.NotBefore))
			_, _ = fmt.Fprintf(rt.deps.Out, "Not After:     %s\n", formatDate(rec.NotAfter))
			_, _ = fmt.Fprintf(rt.deps.Out, "SHA-256:       %s\n", rec.FingerprintSHA256)
			_, _ = fmt.Fprintf(rt.deps.Out, "Vault / Item:  %s / %s\n", rec.VaultName, rec.ItemTitle)
			_, _ = fmt.Fprintf(rt.deps.Out, "Cert Ref:      %s\n", store.SecretRef(rec.VaultName, rec.ItemTitle, "certificate"))
			if hasKey {
				_, _ = fmt.Fprintf(rt.deps.Out, "Key Ref:       %s\n", store.SecretRef(rec.VaultName, rec.ItemTitle, "private_key"))
			}
			if rec.PKCS12Passphrase != "" {
				_, _ = fmt.Fprintf(rt.deps.Out, "P12 Pass Ref:  %s\n", store.SecretRef(rec.VaultName, rec.ItemTitle, "p12_passphrase"))
			}
			return nil
		},
	}
}

func newCertExportCmd(rt *appRuntime) *cobra.Command {
	var (
		includeKey   bool
		fullChain    bool
		outDir       string
		outP12       string
		p12Pass      string
		p12PassEnv   string
		p12EmptyPass bool
		force        bool
	)

	cmd := &cobra.Command{
		Use:   "export <serial-or-cn>",
		Short: "Export an X.509 certificate (and optionally private key, fullchain, or PKCS#12 .p12)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			rec, err := svc.GetX509Cert(cmd.Context(), rt.caVault(cfg, ""), args[0])
			if err != nil {
				return err
			}
			defer clear(rec.PrivateKeyPEM)

			if (outP12 != "" || includeKey) && len(rec.PrivateKeyPEM) == 0 && rec.DestVault != "" {
				destRec, dErr := svc.GetX509Cert(cmd.Context(), rec.DestVault, rec.Serial)
				if dErr != nil && rec.CommonName != "" {
					destRec, dErr = svc.GetX509Cert(cmd.Context(), rec.DestVault, rec.CommonName)
				}
				if dErr == nil {
					rec.PrivateKeyPEM = destRec.PrivateKeyPEM
					if rec.PKCS12Passphrase == "" {
						rec.PKCS12Passphrase = destRec.PKCS12Passphrase
					}
				}
			}

			var p12Password string
			if outP12 != "" {
				var explicit bool
				var pErr error
				p12Password, explicit, pErr = resolvePKCS12Password(cmd.Context(), cmd, svc, p12Pass, p12PassEnv, p12EmptyPass, true)
				if pErr != nil {
					return pErr
				}
				if !explicit {
					if rec.PKCS12Passphrase != "" {
						p12Password = rec.PKCS12Passphrase
					} else {
						return fmt.Errorf("--out-p12 requires a passphrase via --p12-pass, --p12-pass-env, or --p12-empty-pass")
					}
				}
			}

			if outP12 != "" {
				if err := writePKCS12Output(outP12, rec.CertPEM, rec.PrivateKeyPEM, rec.FullChainPEM, p12Password, force); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(rt.deps.Out, "Wrote %s (0600 PKCS#12)\n", outP12)
				if outDir == "" && !includeKey {
					return nil
				}
			}

			if outDir == "" {
				if includeKey {
					return fmt.Errorf("--include-key requires --out-dir so private keys are written with 0600 permissions")
				}
				if fullChain && len(rec.FullChainPEM) > 0 {
					_, err = rt.deps.Out.Write(rec.FullChainPEM)
					return err
				}
				_, err = rt.deps.Out.Write(rec.CertPEM)
				return err
			}

			base := fsutil.SafeFileBase(rec.CommonName)
			certPath := filepath.Join(outDir, base+".crt.pem")
			if err := fsutil.WriteFileAtomic(certPath, rec.CertPEM, 0o644, force); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Wrote %s\n", certPath)

			if fullChain && len(rec.FullChainPEM) > 0 {
				chainPath := filepath.Join(outDir, base+".fullchain.pem")
				if err := fsutil.WriteFileAtomic(chainPath, rec.FullChainPEM, 0o644, force); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(rt.deps.Out, "Wrote %s\n", chainPath)
			}
			if includeKey {
				if len(rec.PrivateKeyPEM) == 0 {
					return fmt.Errorf("certificate %q has no stored private key (likely CSR-signed)", rec.Serial)
				}
				keyPath := filepath.Join(outDir, base+".key.pem")
				if err := fsutil.WriteFileAtomic(keyPath, rec.PrivateKeyPEM, 0o600, force); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(rt.deps.Out, "Wrote %s (0600)\n", keyPath)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&includeKey, "include-key", false, "Also export private key (0600; requires --out-dir)")
	cmd.Flags().BoolVar(&fullChain, "fullchain", false, "Export fullchain PEM")
	cmd.Flags().StringVar(&outDir, "out-dir", "", "Directory to write exported files (prints cert PEM to stdout if omitted)")
	cmd.Flags().StringVar(&outP12, "out-p12", "", "Write AES-256 encrypted PKCS#12 (.p12) bundle (0600) to path")
	cmd.Flags().StringVar(&p12Pass, "p12-pass", "", "Passphrase (or op:// reference) for --out-p12 (defaults to saved 1Password passphrase if present)")
	cmd.Flags().StringVar(&p12PassEnv, "p12-pass-env", "", "Environment variable holding passphrase (or op:// reference) for --out-p12")
	cmd.Flags().BoolVar(&p12EmptyPass, "p12-empty-pass", false, "Allow an empty passphrase for --out-p12")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output files")
	return cmd
}

func newCertRenewCmd(rt *appRuntime) *cobra.Command {
	var (
		ttlStr        string
		csrPath       string
		revokeOld     bool
		destVault     string
		allowRootLeaf bool
		allowWeakKey  bool
		outCert       string
		outKey        string
		outChain      string
		outP12        string
		storeP12      bool
		p12Pass       string
		p12PassEnv    string
		p12EmptyPass  bool
		force         bool
	)

	cmd := &cobra.Command{
		Use:   "renew <serial-or-cn>",
		Short: "Renew an existing X.509 certificate",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			var (
				p12Password string
				hasP12Pass  bool
			)
			if storeP12 || outP12 != "" {
				var pErr error
				p12Password, hasP12Pass, pErr = resolvePKCS12Password(cmd.Context(), cmd, svc, p12Pass, p12PassEnv, p12EmptyPass, true)
				if pErr != nil {
					return pErr
				}
			}
			if outP12 != "" && !storeP12 && !hasP12Pass {
				oldRec, gErr := svc.GetX509Cert(cmd.Context(), rt.caVault(cfg, ""), args[0])
				if gErr != nil {
					return gErr
				}
				clear(oldRec.PrivateKeyPEM)
				savedPass := oldRec.PKCS12Passphrase
				if savedPass == "" && oldRec.DestVault != "" && oldRec.DestItemTitle != "" {
					if resolved, rErr := svc.ResolveSecret(cmd.Context(), store.SecretRef(oldRec.DestVault, oldRec.DestItemTitle, "p12_passphrase")); rErr == nil {
						savedPass = resolved
					}
				}
				if savedPass == "" {
					return fmt.Errorf("--out-p12 requires a passphrase via --p12-pass, --p12-pass-env, or --p12-empty-pass")
				}
			}
			var ttl time.Duration
			if ttlStr != "" {
				ttl, err = ca.ParseTTL(ttlStr)
				if err != nil {
					return err
				}
			}
			var csrBytes []byte
			var approvedWeakKey bool
			if csrPath != "" {
				csrBytes, err = os.ReadFile(csrPath)
				if err != nil {
					return fmt.Errorf("read CSR %q: %w", csrPath, err)
				}
				weakWarn, err := ca.CheckCSRPublicKeyStrength(csrBytes)
				if err != nil {
					return err
				}
				approvedWeakKey, err = rt.confirmWeakKeyApproval(weakWarn, allowWeakKey)
				if err != nil {
					return err
				}
			}
			res, err := svc.RenewX509Cert(cmd.Context(), service.RenewCertRequest{
				Vault:            rt.caVault(cfg, ""),
				DestVault:        destVault,
				AllowRootLeaf:    allowRootLeaf,
				AllowWeakKey:     approvedWeakKey,
				Query:            args[0],
				TTL:              ttl,
				CSRPEM:           csrBytes,
				RevokeOld:        revokeOld,
				StorePKCS12:      storeP12,
				PKCS12Passphrase: p12Password,
				PKCS12EmptyPass:  p12EmptyPass,
				HasPKCS12Pass:    hasP12Pass,
			})
			if err != nil {
				return err
			}
			defer clear(res.KeyPEM)
			defer clear(res.PKCS12)

			if outP12 != "" && len(res.PKCS12) == 0 && !hasP12Pass {
				return fmt.Errorf("--out-p12 requires a passphrase via --p12-pass, --p12-pass-env, or --p12-empty-pass")
			}
			if err := writeX509Outputs(res, outCert, outKey, outChain, outP12, p12Password, force); err != nil {
				return err
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, res)
			}
			printX509CertResult(rt.deps.Out, res, outCert, outKey, outChain, outP12)
			return nil
		},
	}

	cmd.Flags().StringVar(&ttlStr, "ttl", "", "New validity duration (defaults to previous certificate's TTL)")
	cmd.Flags().StringVar(&csrPath, "csr", "", "Optional new CSR PEM file")
	cmd.Flags().BoolVar(&revokeOld, "revoke-old", false, "Revoke previous certificate with reason 'superseded'")
	cmd.Flags().StringVar(&destVault, "dest-vault", "", "Optional destination vault for the renewed certificate")
	cmd.Flags().BoolVar(&allowRootLeaf, "allow-root-leaf", false, "Allow signing a leaf certificate directly from a Root CA")
	cmd.Flags().BoolVar(&allowWeakKey, "allow-weak-key", false, "Approve signing a CSR with a weak or non-standard public key")
	cmd.Flags().StringVar(&outCert, "out-cert", "", "Write renewed certificate PEM to path")
	cmd.Flags().StringVar(&outKey, "out-key", "", "Write renewed private key PEM (0600) to path")
	cmd.Flags().StringVar(&outChain, "out-chain", "", "Write full chain PEM to path")
	cmd.Flags().StringVar(&outP12, "out-p12", "", "Write AES-256 encrypted PKCS#12 (.p12) bundle (0600) to path")
	cmd.Flags().BoolVar(&storeP12, "store-p12", false, "Store AES-256 PKCS#12 (.p12) bundle and passphrase in 1Password (auto-generates passphrase if omitted)")
	cmd.Flags().StringVar(&p12Pass, "p12-pass", "", "Passphrase (or op:// reference) for PKCS#12")
	cmd.Flags().StringVar(&p12PassEnv, "p12-pass-env", "", "Environment variable holding PKCS#12 passphrase (or op:// reference)")
	cmd.Flags().BoolVar(&p12EmptyPass, "p12-empty-pass", false, "Allow an empty passphrase for PKCS#12")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output files")
	return cmd
}

func newCertRevokeCmd(rt *appRuntime) *cobra.Command {
	var (
		reasonStr string
		updateCRL bool
	)

	cmd := &cobra.Command{
		Use:   "revoke <serial-or-cn>",
		Short: "Revoke an X.509 certificate",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			reason, _, err := ca.ParseRevocationReason(reasonStr)
			if err != nil {
				return err
			}
			res, err := svc.RevokeX509Cert(cmd.Context(), service.RevokeCertRequest{
				Vault:     rt.caVault(cfg, ""),
				Query:     args[0],
				Reason:    reason,
				UpdateCRL: updateCRL,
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
			_, _ = fmt.Fprintf(rt.deps.Out, "Revoked certificate %q (serial %s, reason: %s)\n", res.Record.CommonName, res.Record.Serial, res.Record.RevocationReason)
			if res.CRL != nil {
				_, _ = fmt.Fprintf(rt.deps.Out, "Rebuilt CRL #%d for CA %q (%d revoked cert(s))\n", res.CRL.CRLNumber, res.CRL.CAName, res.CRL.RevokedCount)
			} else {
				_, _ = fmt.Fprintf(rt.deps.Out, "Run `opca crl generate --ca %s` to publish an updated CRL.\n", res.Record.CAName)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&reasonStr, "reason", string(ca.ReasonUnspecified), "Revocation reason: unspecified, key-compromise, ca-compromise, affiliation-changed, superseded, cessation, certificate-hold, privilege-withdrawn, aa-compromise")
	cmd.Flags().BoolVar(&updateCRL, "update-crl", false, "Rebuild and store the issuing CA's CRL immediately")
	return cmd
}

func resolvePKCS12Password(
	ctx context.Context,
	cmd *cobra.Command,
	svc *service.Service,
	passFlag, passEnvFlag string,
	emptyPass, allowUnset bool,
) (string, bool, error) {
	hasPass := cmd.Flags().Changed("p12-pass")
	hasEnv := strings.TrimSpace(passEnvFlag) != ""
	if emptyPass && ((hasPass && passFlag != "") || hasEnv) {
		return "", false, fmt.Errorf("--p12-empty-pass cannot be combined with --p12-pass or --p12-pass-env")
	}
	if hasPass && hasEnv {
		return "", false, fmt.Errorf("specify either --p12-pass or --p12-pass-env, not both")
	}
	if emptyPass {
		return "", true, nil
	}
	var raw string
	if hasPass {
		if passFlag == "" {
			return "", false, fmt.Errorf("--p12-pass cannot be empty unless --p12-empty-pass is set")
		}
		raw = passFlag
	} else if hasEnv {
		raw = os.Getenv(strings.TrimSpace(passEnvFlag))
		if raw == "" {
			return "", false, fmt.Errorf("environment variable %q for --p12-pass-env is empty or unset", passEnvFlag)
		}
	} else {
		if allowUnset {
			return "", false, nil
		}
		return "", false, fmt.Errorf("--out-p12 requires a passphrase via --p12-pass, --p12-pass-env, or --p12-empty-pass")
	}

	if strings.HasPrefix(strings.TrimSpace(raw), "op://") {
		resolved, err := svc.ResolveSecret(ctx, strings.TrimSpace(raw))
		if err != nil {
			return "", false, fmt.Errorf("resolve PKCS#12 passphrase from 1Password: %w", err)
		}
		if resolved == "" {
			return "", false, fmt.Errorf("resolved PKCS#12 passphrase from %q is empty", raw)
		}
		return resolved, true, nil
	}
	return raw, true, nil
}

func writePKCS12Output(outP12 string, certPEM, keyPEM, chainPEM []byte, password string, force bool) error {
	if len(keyPEM) == 0 {
		return fmt.Errorf("cannot write PKCS#12 %q: certificate has no stored private key", outP12)
	}
	pfx, err := ca.EncodePKCS12(certPEM, keyPEM, chainPEM, password)
	if err != nil {
		return err
	}
	defer clear(pfx)
	return fsutil.WriteFileAtomic(outP12, pfx, 0o600, force)
}

func writeX509Outputs(res *service.X509CertResult, outCert, outKey, outChain, outP12, p12Pass string, force bool) error {
	if outCert != "" {
		if err := fsutil.WriteFileAtomic(outCert, res.CertPEM, 0o644, force); err != nil {
			return err
		}
	}
	if outKey != "" && len(res.KeyPEM) > 0 {
		if err := fsutil.WriteFileAtomic(outKey, res.KeyPEM, 0o600, force); err != nil {
			return err
		}
	}
	if outChain != "" {
		if err := fsutil.WriteFileAtomic(outChain, res.FullChainPEM, 0o644, force); err != nil {
			return err
		}
	}
	if outP12 != "" {
		if len(res.PKCS12) > 0 {
			if err := fsutil.WriteFileAtomic(outP12, res.PKCS12, 0o600, force); err != nil {
				return err
			}
		} else if err := writePKCS12Output(outP12, res.CertPEM, res.KeyPEM, res.FullChainPEM, p12Pass, force); err != nil {
			return err
		}
	}
	return nil
}

func printX509CertResult(out interface{ Write([]byte) (int, error) }, res *service.X509CertResult, outCert, outKey, outChain, outP12 string) {
	_, _ = fmt.Fprintf(out, "Issued X.509 certificate %q in vault %q\n", res.Record.CommonName, res.Record.VaultName)
	_, _ = fmt.Fprintf(out, "  Serial:       %s\n", res.Record.Serial)
	_, _ = fmt.Fprintf(out, "  Profile:      %s\n", res.Record.Profile)
	_, _ = fmt.Fprintf(out, "  Issuer CA:    %s\n", res.Record.CAName)
	_, _ = fmt.Fprintf(out, "  Expires:      %s\n", formatDate(res.Record.NotAfter))
	_, _ = fmt.Fprintf(out, "  Cert Ref:     %s\n", res.CertRef)
	if len(res.KeyPEM) > 0 {
		_, _ = fmt.Fprintf(out, "  Key Ref:      %s\n", res.KeyRef)
	}
	if res.PKCS12PassRef != "" {
		_, _ = fmt.Fprintf(out, "  P12 Pass Ref: %s\n", res.PKCS12PassRef)
	}
	if outCert != "" {
		_, _ = fmt.Fprintf(out, "  Wrote Cert:   %s\n", outCert)
	}
	if outKey != "" && len(res.KeyPEM) > 0 {
		_, _ = fmt.Fprintf(out, "  Wrote Key:    %s (0600)\n", outKey)
	}
	if outChain != "" {
		_, _ = fmt.Fprintf(out, "  Wrote Chain:  %s\n", outChain)
	}
	if outP12 != "" {
		_, _ = fmt.Fprintf(out, "  Wrote PKCS12: %s (0600)\n", outP12)
	}
}
