package tui

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"charm.land/huh/v2"
	"github.com/chrillebile/opca/internal/ca"
	"github.com/chrillebile/opca/internal/config"
	"github.com/chrillebile/opca/internal/service"
)

func (a *app) pickVaultConfig(ctx context.Context, diskCfg *config.Config) (bool, error) {
	vaults, err := a.svc.Store.ListVaults(ctx)
	if err != nil {
		return false, err
	}
	if len(vaults) == 0 {
		return false, fmt.Errorf("no accessible 1Password vaults found")
	}

	vaultOpts := make([]huh.Option[string], 0, len(vaults)+1)
	vaultOpts = append(vaultOpts, huh.NewOption("<keep unset / inherit default>", ""))
	for _, v := range vaults {
		vaultOpts = append(vaultOpts, huh.NewOption(fmt.Sprintf("%s (%s)", v.Title, v.ID), v.Title))
	}

	defaultVault := diskCfg.Vault
	if defaultVault == "" {
		defaultVault = vaults[0].Title
	}
	rootVault := diskCfg.RootVault
	caVault := diskCfg.CAVault
	sshVault := diskCfg.SSHVault

	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("Default Vault").
				Options(vaultOpts[1:]...).
				Value(&defaultVault),
			huh.NewSelect[string]().
				Title("Root CA Vault (optional isolation)").
				Options(vaultOpts...).
				Value(&rootVault),
			huh.NewSelect[string]().
				Title("Intermediate CA & X.509 Cert Vault (optional)").
				Options(vaultOpts...).
				Value(&caVault),
			huh.NewSelect[string]().
				Title("SSH CA & Cert Vault (optional)").
				Options(vaultOpts...).
				Value(&sshVault),
		),
	))
	if err != nil || aborted {
		return aborted, err
	}

	diskCfg.Vault = defaultVault
	diskCfg.RootVault = rootVault
	diskCfg.CAVault = caVault
	diskCfg.SSHVault = sshVault
	return false, nil
}

func (a *app) firstRunWizard(ctx context.Context) (bool, error) {
	if a.opts.Connect == nil {
		return false, fmt.Errorf("1Password connection callback is not configured")
	}

	a.printHeader()
	_, _ = fmt.Fprintln(a.out, a.badgeStyle.Render("Welcome to opca — First-Run 1Password Setup"))

	for {
		authMode := a.cfg.AuthMode
		if authMode == "" {
			authMode = "auto"
		}
		account := a.cfg.Account

		aborted, err := a.runForm(ctx, a.newForm(
			huh.NewGroup(
				huh.NewSelect[string]().
					Title("1Password Authentication Mode").
					Description("Service Account mode uses OP_SERVICE_ACCOUNT_TOKEN; Desktop App uses Touch ID / biometrics.").
					Options(
						huh.NewOption("Auto (Service Account if token set, else Desktop App)", "auto"),
						huh.NewOption("1Password Desktop App (Touch ID / biometrics)", "desktop"),
						huh.NewOption("1Password Service Account (OP_SERVICE_ACCOUNT_TOKEN)", "service-account"),
					).
					Value(&authMode),
				huh.NewInput().
					Title("1Password Desktop Account Name (if using Desktop App)").
					Placeholder("my.1password.com or Personal").
					Value(&account),
			),
		))
		if err != nil {
			return false, err
		}
		if aborted {
			return false, nil
		}

		cfgCopy := *a.cfg
		cfgCopy.AuthMode = authMode
		cfgCopy.Account = strings.TrimSpace(account)

		svc, connErr := a.opts.Connect(ctx, &cfgCopy)
		if connErr != nil {
			_, _ = fmt.Fprintln(a.out, a.errorStyle.Render("Connection failed: "+connErr.Error()))
			retry := true
			retryAborted, retryErr := a.runForm(ctx, a.newForm(
				huh.NewGroup(
					huh.NewConfirm().
						Title("Try again?").
						Value(&retry),
				),
			))
			if retryErr != nil {
				return false, retryErr
			}
			if retryAborted || !retry {
				return false, nil
			}
			continue
		}

		a.svc = svc
		a.cfg.AuthMode = cfgCopy.AuthMode
		a.cfg.Account = cfgCopy.Account
		break
	}

	diskCfg, err := config.LoadFile(a.cfgPath)
	if err != nil {
		return false, err
	}
	diskCfg.AuthMode = a.cfg.AuthMode
	diskCfg.Account = a.cfg.Account

	aborted, err := a.pickVaultConfig(ctx, diskCfg)
	if err != nil {
		return false, err
	}
	if aborted {
		return false, nil
	}

	if err := config.Save(a.cfgPath, diskCfg); err != nil {
		return false, err
	}
	*a.cfg = *diskCfg
	config.ApplyEnv(a.cfg)

	return a.showSuccess(ctx, "1Password Setup Complete", []string{
		"Config Path: " + valueOrUnset(a.cfgPath),
		"Auth Mode:   " + valueOrUnset(diskCfg.AuthMode),
		"Account:     " + valueOrUnset(diskCfg.Account),
		"Default:     " + valueOrUnset(diskCfg.Vault),
		"Root Vault:  " + valueOrUnset(diskCfg.RootVault),
		"CA Vault:    " + valueOrUnset(diskCfg.CAVault),
		"SSH Vault:   " + valueOrUnset(diskCfg.SSHVault),
	}), nil
}

func (a *app) settingsFlow(ctx context.Context) (bool, error) {
	prevAuth := a.cfg.AuthMode
	prevAccount := a.cfg.Account

	diskCfg, err := config.LoadFile(a.cfgPath)
	if err != nil {
		return true, err
	}

	authMode := diskCfg.AuthMode
	if authMode == "" {
		authMode = "auto"
	}
	account := diskCfg.Account

	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("1Password Authentication Mode").
				Options(
					huh.NewOption("Auto (Service Account if token set, else Desktop App)", "auto"),
					huh.NewOption("1Password Desktop App (Touch ID / biometrics)", "desktop"),
					huh.NewOption("1Password Service Account (OP_SERVICE_ACCOUNT_TOKEN)", "service-account"),
				).
				Value(&authMode),
			huh.NewInput().
				Title("1Password Desktop Account Name (if using Desktop App)").
				Value(&account),
		),
	))
	if err != nil || aborted {
		return true, err
	}

	diskCfg.AuthMode = authMode
	diskCfg.Account = strings.TrimSpace(account)

	aborted, err = a.pickVaultConfig(ctx, diskCfg)
	if err != nil || aborted {
		return true, err
	}

	if err := config.Save(a.cfgPath, diskCfg); err != nil {
		return true, err
	}
	*a.cfg = *diskCfg
	config.ApplyEnv(a.cfg)

	if (a.cfg.AuthMode != prevAuth || a.cfg.Account != prevAccount) && a.opts.Connect != nil {
		newSvc, cErr := a.opts.Connect(ctx, a.cfg)
		if cErr != nil {
			return true, fmt.Errorf("saved config, but failed to reconnect: %w", cErr)
		}
		a.svc = newSvc
	}

	return a.showSuccess(ctx, "Saved Configuration", []string{
		"Config Path: " + valueOrUnset(a.cfgPath),
		"Default:     " + valueOrUnset(diskCfg.Vault),
		"Root Vault:  " + valueOrUnset(diskCfg.RootVault),
		"CA Vault:    " + valueOrUnset(diskCfg.CAVault),
		"SSH Vault:   " + valueOrUnset(diskCfg.SSHVault),
	}), nil
}

func (a *app) flowPrune(ctx context.Context) (bool, error) {
	var (
		olderThanStr = "30d"
		scope        = "both"
	)
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewInput().
				Title("Archive Certificates Expired Older Than").
				Description("Examples: 30d, 90d, 720h").
				Validate(validateTTLInput).
				Value(&olderThanStr),
			huh.NewSelect[string]().
				Title("Certificate Types to Prune").
				Options(
					huh.NewOption("Both X.509 and OpenSSH", "both"),
					huh.NewOption("X.509 Certificates Only", "x509"),
					huh.NewOption("OpenSSH Certificates Only", "ssh"),
				).
				Value(&scope),
		),
	))
	if err != nil || aborted {
		return true, err
	}

	olderThan, _ := ca.ParseTTL(olderThanStr)
	includeX509 := scope != "ssh"
	includeSSH := scope != "x509"

	preview, err := a.svc.Prune(ctx, service.PruneRequest{
		X509Vault:   a.caVault(),
		SSHVault:    a.sshVault(),
		OlderThan:   olderThan,
		DryRun:      true,
		IncludeX509: includeX509,
		IncludeSSH:  includeSSH,
	})
	if err != nil {
		return true, err
	}
	if len(preview.Items) == 0 {
		return a.showSuccess(ctx, "Nothing to Prune", []string{
			fmt.Sprintf("No expired non-revoked certificates older than %s (cutoff: %s).", olderThanStr, preview.Cutoff.Format(time.RFC3339)),
		}), nil
	}

	limit := len(preview.Items)
	if limit > 20 {
		limit = 20
	}
	_, _ = fmt.Fprintf(a.out, "\nCertificates to archive (expired before %s):\n", preview.Cutoff.Format("2006-01-02"))
	for _, it := range preview.Items[:limit] {
		_, _ = fmt.Fprintf(a.out, "  - [%s] %s (%s in %s, expired %s)\n",
			it.Kind, it.Identifier, it.ItemTitle, it.Vault, it.ExpiredAt.Format("2006-01-02"))
	}
	if len(preview.Items) > limit {
		_, _ = fmt.Fprintf(a.out, "  ... and %d more\n", len(preview.Items)-limit)
	}

	confirm := false
	aborted, err = a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title(fmt.Sprintf("Archive %d expired certificate(s) in 1Password?", len(preview.Items))).
				Value(&confirm),
		),
	))
	if err != nil || aborted || !confirm {
		return true, err
	}

	res, err := a.svc.Prune(ctx, service.PruneRequest{
		X509Vault:   a.caVault(),
		SSHVault:    a.sshVault(),
		OlderThan:   olderThan,
		DryRun:      false,
		IncludeX509: includeX509,
		IncludeSSH:  includeSSH,
	})
	if err != nil {
		return true, err
	}
	lines := []string{
		fmt.Sprintf("Archived %d expired certificate(s)", len(res.Items)),
		"Cutoff: " + res.Cutoff.Format(time.RFC3339),
	}
	for _, w := range res.Warnings {
		lines = append(lines, "Warning: "+w)
	}
	return a.showSuccess(ctx, "Vault Prune Complete", lines), nil
}

func (a *app) flowMigrate(ctx context.Context) (bool, error) {
	vaults, err := a.svc.Store.ListVaults(ctx)
	if err != nil {
		return true, err
	}
	if len(vaults) == 0 {
		return true, fmt.Errorf("no accessible 1Password vaults found")
	}

	configured := make(map[string]bool)
	for _, v := range []string{a.rootVault(), a.caVault(), a.sshVault(), a.cfg.Vault} {
		if t := strings.ToLower(strings.TrimSpace(v)); t != "" {
			configured[t] = true
		}
	}

	opts := make([]huh.Option[string], 0, len(vaults))
	for _, v := range vaults {
		opt := huh.NewOption(fmt.Sprintf("%s (%s)", v.Title, v.ID), v.Title)
		if configured[strings.ToLower(strings.TrimSpace(v.Title))] || configured[strings.ToLower(strings.TrimSpace(v.ID))] {
			opt = opt.Selected(true)
		}
		opts = append(opts, opt)
	}

	var selectedVaults []string
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewMultiSelect[string]().
				Title("Select Vaults to Migrate").
				Description("Space to toggle vaults (include destination vaults like App-Secrets if used), Enter to preview").
				Options(opts...).
				Validate(func(vals []string) error {
					if len(vals) == 0 {
						return fmt.Errorf("select at least one vault")
					}
					return nil
				}).
				Value(&selectedVaults),
		),
	))
	if err != nil || aborted {
		return true, err
	}

	preview, err := a.svc.Migrate(ctx, service.MigrateRequest{
		Vaults: selectedVaults,
		DryRun: true,
	})
	if err != nil {
		return true, err
	}
	if len(preview.Items) == 0 {
		lines := []string{
			fmt.Sprintf("All %d scanned opca item(s) are already up to date.", preview.Scanned),
			"Vaults: " + strings.Join(preview.Vaults, ", "),
		}
		for _, w := range preview.Warnings {
			lines = append(lines, "Warning: "+w)
		}
		return a.showSuccess(ctx, "Already Up to Date", lines), nil
	}

	limit := len(preview.Items)
	if limit > 20 {
		limit = 20
	}
	_, _ = fmt.Fprintf(a.out, "\nItems to upgrade (%d of %d scanned):\n", len(preview.Items), preview.Scanned)
	for _, it := range preview.Items[:limit] {
		_, _ = fmt.Fprintf(a.out, "  - [%s] %s (%s): %s\n",
			it.Kind, it.ItemTitle, it.Vault, strings.Join(it.Changes, "; "))
	}
	if len(preview.Items) > limit {
		_, _ = fmt.Fprintf(a.out, "  ... and %d more\n", len(preview.Items)-limit)
	}

	confirm := false
	aborted, err = a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title(fmt.Sprintf("Migrate %d item(s) in 1Password?", len(preview.Items))).
				Value(&confirm),
		),
	))
	if err != nil || aborted || !confirm {
		return true, err
	}

	res, err := a.svc.Migrate(ctx, service.MigrateRequest{
		Vaults: selectedVaults,
		DryRun: false,
	})
	if err != nil {
		return true, err
	}
	lines := []string{
		fmt.Sprintf("Migrated %d of %d scanned item(s)", len(res.Items), res.Scanned),
		"Vaults: " + strings.Join(res.Vaults, ", "),
	}
	for _, w := range res.Warnings {
		lines = append(lines, "Warning: "+w)
	}
	return a.showSuccess(ctx, "Vault Migration Complete", lines), nil
}

func validateNonEmpty(label string) func(string) error {
	return func(s string) error {
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("%s cannot be empty", label)
		}
		return nil
	}
}

func validateTTLInput(s string) error {
	_, err := ca.ParseTTL(s)
	return err
}

func validateExistingFile(path string) error {
	p := strings.TrimSpace(path)
	if p == "" {
		return fmt.Errorf("file path is required")
	}
	info, err := os.Stat(p)
	if err != nil {
		return fmt.Errorf("cannot read %q: %w", p, err)
	}
	if info.IsDir() {
		return fmt.Errorf("%q is a directory, not a file", p)
	}
	return nil
}

func validateSANsForProfile(raw string, profile ca.Profile) error {
	sans, err := ca.ParseSANs(parseCommaList(raw))
	if err != nil {
		return err
	}
	if (profile == ca.ProfileServer || profile == ca.ProfileMTLS) &&
		len(sans.DNSNames)+len(sans.IPAddresses)+len(sans.URIs) == 0 {
		return fmt.Errorf("profile %q requires at least one DNS, IP, or URI SAN", profile)
	}
	return nil
}

func parseCommaList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
