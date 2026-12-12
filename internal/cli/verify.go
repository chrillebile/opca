package cli

import (
	"fmt"
	"os"

	"github.com/chrillebile/opca/internal/service"
	"github.com/spf13/cobra"
)

func newVerifyCmd(rt *appRuntime) *cobra.Command {
	var (
		caName   string
		certPath string
		dnsName  string
		checkCRL bool
	)

	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify an X.509 certificate against a CA chain and optional CRL",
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
			certPEM, err := os.ReadFile(certPath)
			if err != nil {
				return fmt.Errorf("read certificate %q: %w", certPath, err)
			}
			res, err := svc.VerifyX509Cert(cmd.Context(), service.VerifyCertRequest{
				Vault:     rt.caVault(cfg, ""),
				RootVault: rt.rootVault(cfg, ""),
				CAName:    caName,
				CertPEM:   certPEM,
				DNSName:   dnsName,
				CheckCRL:  checkCRL,
			})
			if err != nil {
				return err
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, res)
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "VALID: %s (serial %s) verified against CA %q (chain depth %d, CRL checked: %t)\n",
				res.CommonName, res.Serial, res.CAName, res.ChainDepth, res.CheckedCRL)
			return nil
		},
	}

	cmd.Flags().StringVar(&caName, "ca", "", "CA name (defaults to config default_ca)")
	cmd.Flags().StringVar(&certPath, "cert", "", "Path to certificate PEM file (required)")
	cmd.Flags().StringVar(&dnsName, "dns", "", "Verify hostname matches SANs")
	cmd.Flags().BoolVar(&checkCRL, "check-crl", false, "Check certificate serial against stored CRL")
	_ = cmd.MarkFlagRequired("cert")
	return cmd
}
