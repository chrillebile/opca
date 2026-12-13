package cli

import (
	"fmt"
	"strings"

	"github.com/chrillebile/opca/internal/service"
	"github.com/spf13/cobra"
)

func newMigrateCmd(rt *appRuntime) *cobra.Command {
	var (
		targetVaults []string
		allVaults    bool
		dryRun       bool
	)

	cmd := &cobra.Command{
		Use:   "migrate",
		Short: "Upgrade existing opca 1Password items in place with new native fields",
		Long: "Scans existing opca items in 1Password and non-destructively adds or upgrades native fields " +
			"(top-level Expires Date fields, same-vault Issuer CA Reference links, and CRL/OCSP URL fields) " +
			"without altering Item IDs, titles, secrets, attachments, or custom user fields.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if allVaults && len(targetVaults) > 0 {
				return fmt.Errorf("--all-vaults and --vaults cannot be used together")
			}
			svc, cfg, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}

			var vaults []string
			switch {
			case allVaults:
				listed, err := svc.Store.ListVaults(cmd.Context())
				if err != nil {
					return err
				}
				for _, v := range listed {
					vaults = append(vaults, v.Title)
				}
			case len(targetVaults) > 0:
				vaults = targetVaults
			case rt.flags.RootVault != "" || rt.flags.CAVault != "" || rt.flags.SSHVault != "" || rt.flags.Vault != "":
				for _, v := range []string{rt.flags.RootVault, rt.flags.CAVault, rt.flags.SSHVault, rt.flags.Vault} {
					if strings.TrimSpace(v) != "" {
						vaults = append(vaults, v)
					}
				}
			default:
				for _, v := range []string{cfg.RootVault, cfg.CAVault, cfg.SSHVault, cfg.Vault} {
					if strings.TrimSpace(v) != "" {
						vaults = append(vaults, v)
					}
				}
			}

			res, err := svc.Migrate(cmd.Context(), service.MigrateRequest{
				Vaults: vaults,
				DryRun: dryRun,
			})
			if err != nil {
				return err
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, res)
			}

			vaultList := strings.Join(res.Vaults, ", ")
			if len(res.Items) == 0 {
				_, _ = fmt.Fprintf(rt.deps.Out, "All %d opca item(s) across %s are already up to date.\n", res.Scanned, vaultList)
				for _, w := range res.Warnings {
					_, _ = fmt.Fprintf(rt.deps.Err, "warning: %s\n", w)
				}
				return nil
			}

			rows := make([][]string, 0, len(res.Items))
			for _, it := range res.Items {
				rows = append(rows, []string{
					it.Kind,
					it.ItemTitle,
					it.Vault,
					strings.Join(it.Changes, "; "),
				})
			}
			printTable(rt.deps.Out, []string{"TYPE", "ITEM TITLE", "VAULT", "CHANGES"}, rows)

			action := "Migrated"
			if dryRun {
				action = "Would migrate"
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "\n%s %d of %d scanned item(s) across %s.\n", action, len(res.Items), res.Scanned, vaultList)
			for _, w := range res.Warnings {
				_, _ = fmt.Fprintf(rt.deps.Err, "warning: %s\n", w)
			}
			return nil
		},
	}

	cmd.Flags().StringSliceVar(&targetVaults, "vaults", nil, "Vault name(s) or ID(s) to migrate (defaults to configured vaults)")
	cmd.Flags().BoolVar(&allVaults, "all-vaults", false, "Scan and migrate opca items across all accessible 1Password vaults")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview item upgrades without modifying 1Password")
	return cmd
}
