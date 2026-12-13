package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"charm.land/huh/v2"
	"charm.land/lipgloss/v2"
	"github.com/chrillebile/opca/internal/config"
	"github.com/chrillebile/opca/internal/service"
)

// VaultOverrides captures CLI vault flags passed into the interactive UI.
type VaultOverrides struct {
	Vault     string
	RootVault string
	CAVault   string
	SSHVault  string
}

// Options configures interactive TUI execution.
type Options struct {
	In         io.Reader
	Out        io.Writer
	Accessible bool
	VaultFlags VaultOverrides
	Connect    func(ctx context.Context, cfg *config.Config) (*service.Service, error)
}

type app struct {
	svc     *service.Service
	cfg     *config.Config
	cfgPath string
	opts    Options
	in      io.Reader
	out     io.Writer

	headerStyle  lipgloss.Style
	badgeStyle   lipgloss.Style
	successStyle lipgloss.Style
	errorStyle   lipgloss.Style
	mutedStyle   lipgloss.Style
}

// Run launches the guided interactive terminal UI loop.
func Run(ctx context.Context, svc *service.Service, cfg *config.Config, cfgPath string, opts Options) error {
	if opts.In == nil {
		opts.In = os.Stdin
	}
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if cfg == nil {
		cfg = &config.Config{AuthMode: "auto"}
	}

	a := &app{
		svc:     svc,
		cfg:     cfg,
		cfgPath: cfgPath,
		opts:    opts,
		in:      opts.In,
		out:     opts.Out,
		headerStyle: lipgloss.NewStyle().
			BorderStyle(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#7571F9")).
			Padding(0, 1).
			MarginBottom(1),
		badgeStyle: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#FFFDF5")).
			Background(lipgloss.Color("#7571F9")).
			Bold(true).
			Padding(0, 1),
		successStyle: lipgloss.NewStyle().
			BorderStyle(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#02BF87")).
			Padding(0, 1).
			MarginTop(1).
			MarginBottom(1),
		errorStyle: lipgloss.NewStyle().
			BorderStyle(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#ED567A")).
			Padding(0, 1).
			MarginTop(1).
			MarginBottom(1),
		mutedStyle: lipgloss.NewStyle().
			Foreground(lipgloss.Color("243")),
	}

	if a.svc == nil {
		ok, err := a.firstRunWizard(ctx)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
	}

	return a.mainLoop(ctx)
}

func (a *app) rootVault() string {
	return a.cfg.EffectiveRootVault(a.opts.VaultFlags.RootVault, a.opts.VaultFlags.Vault)
}

func (a *app) caVault() string {
	return a.cfg.EffectiveCAVault(a.opts.VaultFlags.CAVault, a.opts.VaultFlags.Vault)
}

func (a *app) sshVault() string {
	return a.cfg.EffectiveSSHVault(a.opts.VaultFlags.SSHVault, a.opts.VaultFlags.Vault)
}

func (a *app) newForm(groups ...*huh.Group) *huh.Form {
	return huh.NewForm(groups...).
		WithTheme(huh.ThemeFunc(huh.ThemeCharm)).
		WithInput(a.in).
		WithOutput(a.out).
		WithAccessible(a.opts.Accessible)
}

func (a *app) runForm(ctx context.Context, form *huh.Form) (aborted bool, err error) {
	err = form.RunWithContext(ctx)
	if errors.Is(err, huh.ErrUserAborted) {
		return true, nil
	}
	return false, err
}

func (a *app) printHeader() {
	rootV := valueOrUnset(a.rootVault())
	caV := valueOrUnset(a.caVault())
	sshV := valueOrUnset(a.sshVault())
	auth := valueOrUnset(a.cfg.AuthMode)
	if a.cfg.Account != "" {
		auth = fmt.Sprintf("%s (%s)", auth, a.cfg.Account)
	}

	title := a.badgeStyle.Render("opca") + "  1Password Certificate Authority (X.509 + OpenSSH)"
	meta := a.mutedStyle.Render(fmt.Sprintf("Auth: %s  |  Root Vault: %s  |  CA Vault: %s  |  SSH Vault: %s", auth, rootV, caV, sshV))
	_, _ = fmt.Fprintln(a.out, a.headerStyle.Render(title+"\n"+meta))
}

func (a *app) showSuccess(ctx context.Context, title string, lines []string) bool {
	body := title + "\n" + strings.Join(lines, "\n")
	_, _ = fmt.Fprintln(a.out, a.successStyle.Render(body))
	return a.pauseOrExit(ctx)
}

func (a *app) showError(ctx context.Context, err error) bool {
	_, _ = fmt.Fprintln(a.out, a.errorStyle.Render("Error: "+err.Error()))
	return a.pauseOrExit(ctx)
}

func (a *app) pauseOrExit(ctx context.Context) bool {
	cont := true
	aborted, err := a.runForm(ctx, a.newForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title("Return to menu?").
				Affirmative("Continue").
				Negative("Exit").
				Value(&cont),
		),
	))
	if aborted || err != nil {
		return false
	}
	return cont
}

func (a *app) mainLoop(ctx context.Context) error {
	for {
		a.printHeader()

		var choice string
		aborted, err := a.runForm(ctx, a.newForm(
			huh.NewGroup(
				huh.NewSelect[string]().
					Title("Main Menu").
					Description("Choose a PKI domain or configure 1Password defaults").
					Options(
						huh.NewOption("X.509 / TLS Certificates", "x509"),
						huh.NewOption("SSH Certificates (OpenSSH)", "ssh"),
						huh.NewOption("Prune Expired Certificates", "prune"),
						huh.NewOption("Migrate Legacy 1Password Items", "migrate"),
						huh.NewOption("Settings & 1Password Setup", "settings"),
						huh.NewOption("Exit", "exit"),
					).
					Value(&choice),
			),
		))
		if err != nil {
			return err
		}
		if aborted || choice == "exit" {
			return nil
		}

		var keepRunning bool
		switch choice {
		case "x509":
			keepRunning, err = a.x509Menu(ctx)
		case "ssh":
			keepRunning, err = a.sshMenu(ctx)
		case "prune":
			keepRunning, err = a.flowPrune(ctx)
		case "migrate":
			keepRunning, err = a.flowMigrate(ctx)
		case "settings":
			keepRunning, err = a.settingsFlow(ctx)
		}
		if err != nil {
			if !a.showError(ctx, err) {
				return nil
			}
			continue
		}
		if !keepRunning {
			return nil
		}
	}
}

func valueOrUnset(s string) string {
	if strings.TrimSpace(s) == "" {
		return "<unset>"
	}
	return s
}
