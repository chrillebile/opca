package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/chrillebile/opca/internal/ca"
	"github.com/chrillebile/opca/internal/fsutil"
	"github.com/chrillebile/opca/internal/service"
	"github.com/chrillebile/opca/internal/store"
	"github.com/spf13/cobra"
)

func newCACmd(rt *appRuntime) *cobra.Command {
	caCmd := &cobra.Command{
		Use:   "ca",
		Short: "Manage X.509 Root and Intermediate Certificate Authorities",
	}

	caCmd.AddCommand(
		newCAInitCmd(rt),
		newCAIntermediateCmd(rt),
		newCAListCmd(rt),
		newCAExportCmd(rt),
		newCARevokeCmd(rt),
	)
	return caCmd
}

func newCAInitCmd(rt *appRuntime) *cobra.Command {
	var (
		cn         string
		org        string
		ou         string
		country    string
		keyTypeStr string
		ttlStr     string
		maxPathLen int
		crlURLs    []string
		ocspURLs   []string
	)

	cmd := &cobra.Command{
		Use:   "init <name>",
		Short: "Initialize a self-signed X.509 Root CA in 1Password",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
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
			if cn == "" {
				cn = args[0]
			}
			res, err := svc.InitRootCA(cmd.Context(), service.InitRootRequest{
				Name:                  args[0],
				Vault:                 rt.rootVault(cfg, ""),
				CommonName:            cn,
				Organization:          org,
				OrganizationalUnit:    ou,
				Country:               country,
				KeyType:               kt,
				TTL:                   ttl,
				MaxPathLen:            &maxPathLen,
				CRLDistributionPoints: crlURLs,
				OCSPServers:           ocspURLs,
			})
			if err != nil {
				return err
			}

			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, res)
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Initialized X.509 Root CA %q in vault %q\n", res.Record.Name, res.Record.VaultName)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Common Name:  %s\n", res.Record.CommonName)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Serial:       %s\n", res.Record.Serial)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Key Type:     %s\n", res.Record.KeyType)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Expires:      %s\n", formatDate(res.Record.NotAfter))
			_, _ = fmt.Fprintf(rt.deps.Out, "  1Password:    %s\n", res.KeyRef)
			return nil
		},
	}

	cmd.Flags().StringVar(&cn, "cn", "", "Common Name (defaults to CA name)")
	cmd.Flags().StringVar(&org, "org", "", "Organization")
	cmd.Flags().StringVar(&ou, "ou", "", "Organizational Unit")
	cmd.Flags().StringVar(&country, "country", "", "Country code (e.g., US, SE)")
	cmd.Flags().StringVar(&keyTypeStr, "key-type", string(ca.KeyTypeECDSAP384), "Key type: ecdsa-p256, ecdsa-p384, ed25519, rsa-2048, rsa-4096")
	cmd.Flags().StringVar(&ttlStr, "ttl", "10y", "Validity duration (e.g., 10y, 1825d)")
	cmd.Flags().IntVar(&maxPathLen, "max-path-len", 1, "Maximum intermediate CA path depth")
	cmd.Flags().StringSliceVar(&crlURLs, "crl-url", nil, "CRL Distribution Point URL(s)")
	cmd.Flags().StringSliceVar(&ocspURLs, "ocsp-url", nil, "OCSP responder URL(s)")
	return cmd
}

func newCAIntermediateCmd(rt *appRuntime) *cobra.Command {
	var (
		issuerName    string
		issuerVault   string
		cn            string
		org           string
		ou            string
		country       string
		keyTypeStr    string
		ttlStr        string
		maxPathLen    int
		permittedDNS  []string
		excludedDNS   []string
		permittedCIDR []string
		excludedCIDR  []string
		crlURLs       []string
		ocspURLs      []string
	)

	cmd := &cobra.Command{
		Use:   "intermediate <name>",
		Short: "Create an Intermediate X.509 CA signed by a Root CA",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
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
			if cn == "" {
				cn = args[0]
			}
			res, err := svc.InitIntermediateCA(cmd.Context(), service.InitIntermediateRequest{
				Name:                  args[0],
				Vault:                 rt.caVault(cfg, ""),
				IssuerName:            issuerName,
				IssuerVault:           rt.rootVault(cfg, issuerVault),
				CommonName:            cn,
				Organization:          org,
				OrganizationalUnit:    ou,
				Country:               country,
				KeyType:               kt,
				TTL:                   ttl,
				MaxPathLen:            &maxPathLen,
				PermittedDNSDomains:   permittedDNS,
				ExcludedDNSDomains:    excludedDNS,
				PermittedCIDRs:        permittedCIDR,
				ExcludedCIDRs:         excludedCIDR,
				CRLDistributionPoints: crlURLs,
				OCSPServers:           ocspURLs,
			})
			if err != nil {
				return err
			}

			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, res)
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Initialized X.509 Intermediate CA %q in vault %q\n", res.Record.Name, res.Record.VaultName)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Issuer CA:    %s (%s)\n", res.Record.IssuerName, res.Record.IssuerVault)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Common Name:  %s\n", res.Record.CommonName)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Serial:       %s\n", res.Record.Serial)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Key Type:     %s\n", res.Record.KeyType)
			_, _ = fmt.Fprintf(rt.deps.Out, "  Expires:      %s\n", formatDate(res.Record.NotAfter))
			_, _ = fmt.Fprintf(rt.deps.Out, "  1Password:    %s\n", res.KeyRef)
			return nil
		},
	}

	cmd.Flags().StringVar(&issuerName, "issuer", "", "Issuing Root/Parent CA name (required)")
	cmd.Flags().StringVar(&issuerVault, "issuer-vault", "", "Vault holding the issuing CA (defaults to --root-vault / --vault)")
	cmd.Flags().StringVar(&cn, "cn", "", "Common Name (defaults to CA name)")
	cmd.Flags().StringVar(&org, "org", "", "Organization")
	cmd.Flags().StringVar(&ou, "ou", "", "Organizational Unit")
	cmd.Flags().StringVar(&country, "country", "", "Country code")
	cmd.Flags().StringVar(&keyTypeStr, "key-type", string(ca.KeyTypeECDSAP256), "Key type: ecdsa-p256, ecdsa-p384, ed25519, rsa-2048, rsa-4096")
	cmd.Flags().StringVar(&ttlStr, "ttl", "3y", "Validity duration")
	cmd.Flags().IntVar(&maxPathLen, "max-path-len", 0, "Maximum subordinate CA depth (0 = leaf certs only)")
	cmd.Flags().StringSliceVar(&permittedDNS, "permitted-dns", nil, "Name constraint: permitted DNS domains/suffixes (e.g., .internal)")
	cmd.Flags().StringSliceVar(&excludedDNS, "excluded-dns", nil, "Name constraint: excluded DNS domains")
	cmd.Flags().StringSliceVar(&permittedCIDR, "permitted-cidr", nil, "Name constraint: permitted IP CIDRs")
	cmd.Flags().StringSliceVar(&excludedCIDR, "excluded-cidr", nil, "Name constraint: excluded IP CIDRs")
	cmd.Flags().StringSliceVar(&crlURLs, "crl-url", nil, "CRL Distribution Point URL(s)")
	cmd.Flags().StringSliceVar(&ocspURLs, "ocsp-url", nil, "OCSP responder URL(s)")
	_ = cmd.MarkFlagRequired("issuer")
	return cmd
}

func newCAListCmd(rt *appRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List X.509 CAs in the configured vault",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			caVault := rt.caVault(cfg, "")
			rootVault := rt.rootVault(cfg, "")
			cas, err := svc.ListX509CAs(cmd.Context(), caVault)
			if err != nil {
				return err
			}
			if rootVault != "" && !strings.EqualFold(rootVault, caVault) {
				rootCAs, rErr := svc.ListX509CAs(cmd.Context(), rootVault)
				if rErr != nil {
					return rErr
				}
				seen := make(map[string]struct{}, len(cas))
				for _, c := range cas {
					seen[c.VaultID+":"+c.ItemID+":"+c.Name] = struct{}{}
				}
				for _, rc := range rootCAs {
					key := rc.VaultID + ":" + rc.ItemID + ":" + rc.Name
					if _, exists := seen[key]; !exists {
						cas = append(cas, rc)
					}
				}
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, cas)
			}
			if len(cas) == 0 {
				_, _ = fmt.Fprintln(rt.deps.Out, "No X.509 CAs found.")
				return nil
			}
			now := svc.Now()
			rows := make([][]string, 0, len(cas))
			for _, c := range cas {
				rows = append(rows, []string{
					c.Name,
					c.Role,
					c.CommonName,
					dashIfEmpty(c.IssuerName),
					c.KeyType,
					certEffectiveStatus(string(c.Status), c.NotAfter, now),
					formatDate(c.NotAfter),
					c.VaultName,
				})
			}
			printTable(rt.deps.Out, []string{"NAME", "ROLE", "COMMON NAME", "ISSUER", "KEY TYPE", "STATUS", "EXPIRES", "VAULT"}, rows)
			return nil
		},
	}
}

func newCAExportCmd(rt *appRuntime) *cobra.Command {
	var (
		chain bool
		out   string
		force bool
	)

	cmd := &cobra.Command{
		Use:   "export <name>",
		Short: "Export a CA certificate or full certificate chain PEM",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			caVault := rt.caVault(cfg, "")
			rootVault := rt.rootVault(cfg, "")
			rec, err := svc.GetX509CA(cmd.Context(), caVault, args[0])
			if err != nil && errors.Is(err, store.ErrNotFound) && rootVault != "" && !strings.EqualFold(rootVault, caVault) {
				rec, err = svc.GetX509CA(cmd.Context(), rootVault, args[0])
			}
			if err != nil {
				return err
			}
			data := rec.CertPEM
			if chain && len(rec.ChainPEM) > 0 {
				data = rec.ChainPEM
			}
			if out == "" {
				_, err = rt.deps.Out.Write(data)
				return err
			}
			if err := fsutil.WriteFileAtomic(out, data, 0o644, force); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Wrote %s\n", out)
			return nil
		},
	}

	cmd.Flags().BoolVar(&chain, "chain", false, "Export full CA chain instead of single CA cert")
	cmd.Flags().StringVar(&out, "out", "", "Output file path (prints to stdout if omitted)")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output file")
	return cmd
}

func newCARevokeCmd(rt *appRuntime) *cobra.Command {
	var (
		reasonStr string
		updateCRL bool
	)

	cmd := &cobra.Command{
		Use:   "revoke <name>",
		Short: "Revoke an Intermediate X.509 CA",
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
			res, err := svc.RevokeX509CA(cmd.Context(), service.RevokeCARequest{
				Vault:     rt.caVault(cfg, ""),
				RootVault: rt.rootVault(cfg, ""),
				CAName:    args[0],
				Reason:    reason,
				UpdateCRL: updateCRL,
			})
			if err != nil {
				return err
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, res)
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Revoked Intermediate CA %q (serial %s, reason: %s)\n",
				res.Record.Name, res.Record.Serial, res.Record.RevocationReason)
			if res.CRL != nil {
				_, _ = fmt.Fprintf(rt.deps.Out, "Rebuilt CRL #%d for issuer CA %q (%d revoked entries)\n",
					res.CRL.CRLNumber, res.CRL.CAName, res.CRL.RevokedCount)
			} else if res.Record.IssuerName != "" {
				_, _ = fmt.Fprintf(rt.deps.Out, "Run `opca crl generate --ca %s` to publish this CA revocation.\n", res.Record.IssuerName)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&reasonStr, "reason", string(ca.ReasonCACompromise), "Revocation reason: unspecified, key-compromise, ca-compromise, affiliation-changed, superseded, cessation, certificate-hold, privilege-withdrawn, aa-compromise")
	cmd.Flags().BoolVar(&updateCRL, "update-crl", false, "Rebuild and store the issuing CA's CRL immediately")
	return cmd
}
