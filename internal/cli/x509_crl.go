package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/chrillebile/opca/internal/ca"
	"github.com/chrillebile/opca/internal/config"
	"github.com/chrillebile/opca/internal/fsutil"
	"github.com/chrillebile/opca/internal/service"
	"github.com/chrillebile/opca/internal/store"
	"github.com/spf13/cobra"
)

func newCRLCmd(rt *appRuntime) *cobra.Command {
	crlCmd := &cobra.Command{
		Use:   "crl",
		Short: "Generate and export X.509 Certificate Revocation Lists (CRLs)",
	}
	crlCmd.AddCommand(
		newCRLGenerateCmd(rt),
		newCRLExportCmd(rt),
	)
	return crlCmd
}

func newCRLGenerateCmd(rt *appRuntime) *cobra.Command {
	var (
		caName string
		ttlStr string
		out    string
		der    bool
		force  bool
	)

	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Generate and store a freshly signed X.509 CRL for a CA",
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
			ttl, err := ca.ParseTTL(ttlStr)
			if err != nil {
				return err
			}
			caVault, subVaults, err := resolveX509CAForCRL(cmd.Context(), svc, rt, cfg, caName)
			if err != nil {
				return err
			}
			rec, err := svc.GenerateCRL(cmd.Context(), service.GenerateCRLRequest{
				Vault:     caVault,
				CAName:    caName,
				TTL:       ttl,
				SubVaults: subVaults,
			})
			if err != nil {
				return err
			}

			if out != "" {
				payload := rec.CRLPEM
				if der {
					parsed, pErr := ca.ParseCRLPEM(rec.CRLPEM)
					if pErr != nil {
						return pErr
					}
					payload = parsed.Raw
				}
				if err := fsutil.WriteFileAtomic(out, payload, 0o644, force); err != nil {
					return err
				}
			}

			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, rec)
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Generated CRL #%d for CA %q (%d revoked cert(s), next update: %s)\n",
				rec.CRLNumber, rec.CAName, rec.RevokedCount, formatDate(rec.NextUpdate))
			if out != "" {
				_, _ = fmt.Fprintf(rt.deps.Out, "  Wrote CRL: %s\n", out)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&caName, "ca", "", "CA name (defaults to config default_ca)")
	cmd.Flags().StringVar(&ttlStr, "ttl", "7d", "CRL validity duration until NextUpdate")
	cmd.Flags().StringVar(&out, "out", "", "Write CRL to file")
	cmd.Flags().BoolVar(&der, "der", false, "Write binary DER instead of PEM when --out is set")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output file")
	return cmd
}

func resolveX509CAForCRL(ctx context.Context, svc *service.Service, rt *appRuntime, cfg *config.Config, caName string) (caVault string, subVaults []string, err error) {
	primary := rt.caVault(cfg, "")
	if _, gErr := svc.GetX509CA(ctx, primary, caName); gErr == nil {
		return primary, nil, nil
	} else if !errors.Is(gErr, store.ErrNotFound) {
		return "", nil, gErr
	}

	root := rt.rootVault(cfg, "")
	if root != "" && !strings.EqualFold(root, primary) {
		if _, gErr := svc.GetX509CA(ctx, root, caName); gErr == nil {
			return root, []string{primary}, nil
		} else if !errors.Is(gErr, store.ErrNotFound) {
			return "", nil, gErr
		}
	}
	return "", nil, fmt.Errorf("CA %q: %w", caName, store.ErrNotFound)
}

func newCRLExportCmd(rt *appRuntime) *cobra.Command {
	var (
		caName string
		out    string
		der    bool
		force  bool
	)

	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export the stored CRL for a CA",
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
			caVault, _, err := resolveX509CAForCRL(cmd.Context(), svc, rt, cfg, caName)
			if err != nil {
				return err
			}
			rec, err := svc.GetCRL(cmd.Context(), caVault, caName)
			if err != nil {
				return err
			}
			payload := rec.CRLPEM
			if der {
				parsed, pErr := ca.ParseCRLPEM(rec.CRLPEM)
				if pErr != nil {
					return pErr
				}
				payload = parsed.Raw
			}
			if out == "" {
				_, err = rt.deps.Out.Write(payload)
				return err
			}
			if err := fsutil.WriteFileAtomic(out, payload, 0o644, force); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Wrote %s\n", out)
			return nil
		},
	}

	cmd.Flags().StringVar(&caName, "ca", "", "CA name (defaults to config default_ca)")
	cmd.Flags().StringVar(&out, "out", "", "Output file path (prints to stdout if omitted)")
	cmd.Flags().BoolVar(&der, "der", false, "Export binary DER instead of PEM")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing output file")
	return cmd
}
