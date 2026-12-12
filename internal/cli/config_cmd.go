package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/chrillebile/opca/internal/config"
	"github.com/chrillebile/opca/internal/store/onepassword"
	"github.com/spf13/cobra"
)

func newConfigCmd(rt *appRuntime) *cobra.Command {
	cfgCmd := &cobra.Command{
		Use:   "config",
		Short: "Inspect and update opca defaults and list available 1Password vaults",
	}

	cfgCmd.AddCommand(
		newConfigShowCmd(rt),
		newConfigSetCmd(rt),
		newConfigVaultsCmd(rt),
	)
	return cfgCmd
}

func newConfigShowCmd(rt *appRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Show effective opca configuration",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, path, err := rt.loadConfig()
			if err != nil {
				return err
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, struct {
					Path   string         `json:"path"`
					Config *config.Config `json:"config"`
				}{Path: path, Config: cfg})
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Config Path:         %s\n", dashIfEmpty(path))
			_, _ = fmt.Fprintf(rt.deps.Out, "Auth Mode:           %s\n", dashIfEmpty(cfg.AuthMode))
			_, _ = fmt.Fprintf(rt.deps.Out, "Desktop Account:     %s\n", dashIfEmpty(cfg.Account))
			_, _ = fmt.Fprintf(rt.deps.Out, "Default Vault:       %s\n", dashIfEmpty(cfg.Vault))
			_, _ = fmt.Fprintf(rt.deps.Out, "Root CA Vault:       %s\n", dashIfEmpty(cfg.RootVault))
			_, _ = fmt.Fprintf(rt.deps.Out, "CA Vault:            %s\n", dashIfEmpty(cfg.CAVault))
			_, _ = fmt.Fprintf(rt.deps.Out, "SSH Vault:           %s\n", dashIfEmpty(cfg.SSHVault))
			_, _ = fmt.Fprintf(rt.deps.Out, "Default X.509 CA:    %s\n", dashIfEmpty(cfg.DefaultCA))
			_, _ = fmt.Fprintf(rt.deps.Out, "Default SSH User CA: %s\n", dashIfEmpty(cfg.DefaultSSHUserCA))
			if len(cfg.SSHProfiles) > 0 {
				names := make([]string, 0, len(cfg.SSHProfiles))
				for k := range cfg.SSHProfiles {
					names = append(names, k)
				}
				slices.Sort(names)
				_, _ = fmt.Fprintf(rt.deps.Out, "SSH Login Profiles:  %s\n", strings.Join(names, ", "))
			}
			return nil
		},
	}
}

func newConfigSetCmd(rt *appRuntime) *cobra.Command {
	var (
		auth             string
		account          string
		vault            string
		rootVault        string
		caVault          string
		sshVault         string
		defaultCA        string
		defaultSSHUserCA string
	)

	cmd := &cobra.Command{
		Use:   "set",
		Short: "Save default settings to ~/.config/opca/config.yaml",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := rt.resolveConfigPath()
			cfg, err := config.LoadFile(path)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("auth") {
				if _, err := onepassword.ParseAuthMode(auth); err != nil {
					return err
				}
				cfg.AuthMode = auth
			}
			if cmd.Flags().Changed("account") {
				cfg.Account = account
			}
			if cmd.Flags().Changed("vault") {
				cfg.Vault = vault
			}
			if cmd.Flags().Changed("root-vault") {
				cfg.RootVault = rootVault
			}
			if cmd.Flags().Changed("ca-vault") {
				cfg.CAVault = caVault
			}
			if cmd.Flags().Changed("ssh-vault") {
				cfg.SSHVault = sshVault
			}
			if cmd.Flags().Changed("default-ca") {
				cfg.DefaultCA = defaultCA
			}
			if cmd.Flags().Changed("default-ssh-user-ca") {
				cfg.DefaultSSHUserCA = defaultSSHUserCA
			}

			if err := config.Save(path, cfg); err != nil {
				return err
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, cfg)
			}
			_, _ = fmt.Fprintf(rt.deps.Out, "Saved config to %s\n", path)
			return nil
		},
	}

	cmd.Flags().StringVar(&auth, "auth", "", "Auth mode: auto, desktop, service-account")
	cmd.Flags().StringVar(&account, "account", "", "1Password desktop account name")
	cmd.Flags().StringVar(&vault, "vault", "", "Default vault")
	cmd.Flags().StringVar(&rootVault, "root-vault", "", "Default Root CA vault")
	cmd.Flags().StringVar(&caVault, "ca-vault", "", "Default Intermediate CA & X.509 cert vault")
	cmd.Flags().StringVar(&sshVault, "ssh-vault", "", "Default SSH CA & cert vault")
	cmd.Flags().StringVar(&defaultCA, "default-ca", "", "Default X.509 CA name")
	cmd.Flags().StringVar(&defaultSSHUserCA, "default-ssh-user-ca", "", "Default SSH User CA name")
	return cmd
}

func newConfigVaultsCmd(rt *appRuntime) *cobra.Command {
	return &cobra.Command{
		Use:   "vaults",
		Short: "List accessible 1Password vaults",
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, _, err := rt.service(cmd.Context())
			if err != nil {
				return err
			}
			vaults, err := svc.Store.ListVaults(cmd.Context())
			if err != nil {
				return err
			}
			if rt.flags.JSON {
				return writeJSON(rt.deps.Out, vaults)
			}
			if len(vaults) == 0 {
				_, _ = fmt.Fprintln(rt.deps.Out, "No vaults accessible.")
				return nil
			}
			rows := make([][]string, 0, len(vaults))
			for _, v := range vaults {
				rows = append(rows, []string{
					v.Title,
					v.ID,
					dashIfEmpty(v.VaultType),
					fmt.Sprintf("%d", v.ActiveItemCount),
				})
			}
			printTable(rt.deps.Out, []string{"TITLE", "ID", "TYPE", "ITEMS"}, rows)
			return nil
		},
	}
}
