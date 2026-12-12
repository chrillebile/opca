package cli

import (
	"fmt"

	"github.com/chrillebile/opca/internal/ca"
	"github.com/chrillebile/opca/internal/service"
	"github.com/spf13/cobra"
)

func newPruneCmd(rt *appRuntime) *cobra.Command {
	var (
		olderThanStr string
		dryRun       bool
		x509Only     bool
		sshOnly      bool
	)

	cmd := &cobra.Command{
		Use:   "prune",
		Short: "Archive expired, non-revoked certificates older than a threshold in 1Password",
		RunE: func(cmd *cobra.Command, args []string) error {
			if x509Only && sshOnly {
				return fmt.Errorf("--x509-only and --ssh-only cannot be used together")
			}
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			olderThan, err := ca.ParseTTL(olderThanStr)
			if err != nil {
				return fmt.Errorf("invalid --older-than duration: %w", err)
			}

			includeX509 := !sshOnly
			includeSSH := !x509Only
			res, err := svc.Prune(cmd.Context(), service.PruneRequest{
				X509Vault:   rt.caVault(cfg, ""),
				SSHVault:    rt.sshVault(cfg, ""),
				OlderThan:   olderThan,
				DryRun:      dryRun,
				IncludeX509: includeX509,
				IncludeSSH:  includeSSH,
			})
			if err != nil {
				return err
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, res)
			}
			if len(res.Items) == 0 {
				_, _ = fmt.Fprintf(rt.deps.Out, "No expired non-revoked certificates older than %s found (cutoff: %s).\n",
					olderThanStr, formatDate(res.Cutoff))
				return nil
			}
			rows := make([][]string, 0, len(res.Items))
			for _, it := range res.Items {
				rows = append(rows, []string{
					it.Kind,
					it.Identifier,
					it.ItemTitle,
					it.Vault,
					formatDate(it.ExpiredAt),
				})
			}
			printTable(rt.deps.Out, []string{"TYPE", "IDENTIFIER", "ITEM TITLE", "VAULT", "EXPIRED"}, rows)
			action := "Archived"
			if dryRun {
				action = "Would archive"
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "\n%s %d item(s) (expired before %s).\n", action, len(res.Items), formatDate(res.Cutoff))
			for _, w := range res.Warnings {
				_, _ = fmt.Fprintf(rt.deps.Err, "warning: %s\n", w)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&olderThanStr, "older-than", "30d", "Only archive certificates expired for at least this duration")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview certificates that would be archived without modifying 1Password")
	cmd.Flags().BoolVar(&x509Only, "x509-only", false, "Only prune X.509 certificates")
	cmd.Flags().BoolVar(&sshOnly, "ssh-only", false, "Only prune OpenSSH certificates")
	return cmd
}
