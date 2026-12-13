package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/chrillebile/opca/internal/config"
	"github.com/chrillebile/opca/internal/service"
	"github.com/chrillebile/opca/internal/store"
	"github.com/chrillebile/opca/internal/store/onepassword"
	"github.com/chrillebile/opca/internal/tui"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// GlobalFlags captures root CLI options shared across subcommands.
type GlobalFlags struct {
	Vault          string
	RootVault      string
	CAVault        string
	SSHVault       string
	Auth           string
	Account        string
	ConfigPath     string
	JSON           bool
	NonInteractive bool
	Accessible     bool
}

// Deps allows injecting I/O, store factory, TTY check, and TUI runner for testing.
type Deps struct {
	Version      string
	In           io.Reader
	Out          io.Writer
	Err          io.Writer
	StoreFactory func(ctx context.Context, cfg *config.Config, flags GlobalFlags) (store.Store, error)
	IsTTY        func() bool
	RunTUI       func(ctx context.Context, svc *service.Service, cfg *config.Config, cfgPath string, opts tui.Options) error
}

type appRuntime struct {
	deps  Deps
	flags GlobalFlags

	mu      sync.Mutex
	cfg     *config.Config
	cfgPath string
	st      store.Store
	svc     *service.Service
}

func (r *appRuntime) resolveConfigPath() string {
	if r.flags.ConfigPath != "" {
		return r.flags.ConfigPath
	}
	path, err := config.DefaultPath()
	if err != nil {
		return ""
	}
	return path
}

func (r *appRuntime) loadConfig() (*config.Config, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.cfg != nil {
		return r.cfg, r.cfgPath, nil
	}
	path := r.resolveConfigPath()
	cfg, err := config.Load(path)
	if err != nil {
		return nil, "", err
	}
	if r.flags.Auth != "" {
		cfg.AuthMode = r.flags.Auth
	}
	if r.flags.Account != "" {
		cfg.Account = r.flags.Account
	}
	r.cfg = cfg
	r.cfgPath = path
	return cfg, path, nil
}

func (r *appRuntime) service(ctx context.Context) (*service.Service, *config.Config, error) {
	cfg, _, err := r.loadConfig()
	if err != nil {
		return nil, nil, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.svc != nil {
		return r.svc, cfg, nil
	}

	svc, err := r.newServiceForConfig(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	r.svc = svc
	return r.svc, cfg, nil
}

func (r *appRuntime) newServiceForConfig(ctx context.Context, cfg *config.Config) (*service.Service, error) {
	var (
		st  store.Store
		err error
	)
	if r.deps.StoreFactory != nil {
		st, err = r.deps.StoreFactory(ctx, cfg, r.flags)
	} else {
		mode, pErr := onepassword.ParseAuthMode(cfg.AuthMode)
		if pErr != nil {
			return nil, pErr
		}
		client, cErr := onepassword.NewClient(ctx, onepassword.ClientConfig{
			AuthMode:           mode,
			DesktopAccountName: cfg.Account,
			Version:            r.deps.Version,
		})
		if cErr != nil {
			return nil, cErr
		}
		st = onepassword.NewStore(client)
	}
	if err != nil {
		return nil, err
	}
	return service.New(st), nil
}

func (r *appRuntime) rootVault(cfg *config.Config, override string) string {
	if override != "" {
		return override
	}
	return cfg.EffectiveRootVault(r.flags.RootVault, r.flags.Vault)
}

func (r *appRuntime) caVault(cfg *config.Config, override string) string {
	if override != "" {
		return override
	}
	return cfg.EffectiveCAVault(r.flags.CAVault, r.flags.Vault)
}

func (r *appRuntime) sshVault(cfg *config.Config, override string) string {
	if override != "" {
		return override
	}
	return cfg.EffectiveSSHVault(r.flags.SSHVault, r.flags.Vault)
}

func (r *appRuntime) confirmWeakKeyApproval(warning string, alreadyAllowed bool) (bool, error) {
	if warning == "" {
		return false, nil
	}
	_, _ = fmt.Fprintf(r.deps.Err, "warning: %s\n", warning)
	if alreadyAllowed {
		return true, nil
	}
	if !r.flags.NonInteractive && !r.flags.JSON && r.deps.IsTTY() {
		_, _ = fmt.Fprint(r.deps.Err, "Approve and continue signing this weak key? [y/N]: ")
		line, _ := bufio.NewReader(r.deps.In).ReadString('\n')
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans == "y" || ans == "yes" {
			return true, nil
		}
		return false, fmt.Errorf("aborted: weak public key was not approved (%s)", warning)
	}
	return false, fmt.Errorf("weak public key requires approval: %s (re-run interactively to approve or pass --allow-weak-key)", warning)
}

// NewRootCmd constructs the opca CLI command tree.
func NewRootCmd(deps Deps) *cobra.Command {
	if deps.In == nil {
		deps.In = os.Stdin
	}
	if deps.Out == nil {
		deps.Out = os.Stdout
	}
	if deps.Err == nil {
		deps.Err = os.Stderr
	}
	if deps.Version == "" {
		deps.Version = "dev"
	}
	if deps.IsTTY == nil {
		deps.IsTTY = func() bool {
			return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
		}
	}
	if deps.RunTUI == nil {
		deps.RunTUI = tui.Run
	}

	rt := &appRuntime{deps: deps}

	rootCmd := &cobra.Command{
		Use:           "opca",
		Short:         "X.509/TLS and OpenSSH Certificate Authority backed by 1Password",
		Long:          "opca manages X.509/TLS and OpenSSH Certificate Authorities, certificates, CRLs, and KRLs stored securely in 1Password vaults via the official 1Password Go SDK.",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       deps.Version,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !rt.flags.NonInteractive && !rt.flags.JSON && rt.deps.IsTTY() {
				return rt.launchUI(cmd.Context())
			}
			return cmd.Help()
		},
	}

	rootCmd.SetIn(deps.In)
	rootCmd.SetOut(deps.Out)
	rootCmd.SetErr(deps.Err)

	pf := rootCmd.PersistentFlags()
	pf.StringVar(&rt.flags.Vault, "vault", "", "Default 1Password vault name or ID")
	pf.StringVar(&rt.flags.RootVault, "root-vault", "", "1Password vault for Root CAs")
	pf.StringVar(&rt.flags.CAVault, "ca-vault", "", "1Password vault for Intermediate CAs and X.509 certificates")
	pf.StringVar(&rt.flags.SSHVault, "ssh-vault", "", "1Password vault for SSH CAs and certificates")
	pf.StringVar(&rt.flags.Auth, "auth", "", "1Password authentication mode: auto, desktop, service-account")
	pf.StringVar(&rt.flags.Account, "account", "", "1Password account name (for desktop app authentication)")
	pf.StringVar(&rt.flags.ConfigPath, "config", "", "Path to opca config file (default ~/.config/opca/config.yaml)")
	pf.BoolVar(&rt.flags.JSON, "json", false, "Output machine-readable JSON")
	pf.BoolVar(&rt.flags.NonInteractive, "non-interactive", false, "Disable automatic interactive UI launch")
	pf.BoolVar(&rt.flags.Accessible, "accessible", false, "Use screen-reader friendly accessible mode in interactive UI")

	rootCmd.AddCommand(
		newCACmd(rt),
		newCertCmd(rt),
		newCRLCmd(rt),
		newVerifyCmd(rt),
		newSSHCmd(rt),
		newPruneCmd(rt),
		newMigrateCmd(rt),
		newConfigCmd(rt),
		newSkillsCmd(rt),
		newUICmd(rt),
	)

	return rootCmd
}

func (r *appRuntime) launchUI(ctx context.Context) error {
	cfg, cfgPath, err := r.loadConfig()
	if err != nil {
		return err
	}
	svc, _, err := r.service(ctx)
	if err != nil {
		canOnboard := r.deps.StoreFactory == nil &&
			strings.TrimSpace(cfg.Account) == "" &&
			strings.TrimSpace(os.Getenv("OP_SERVICE_ACCOUNT_TOKEN")) == ""
		if !canOnboard {
			return fmt.Errorf("connect to 1Password for interactive UI: %w (hint: pass --account <name> or set OP_SERVICE_ACCOUNT_TOKEN)", err)
		}
		svc = nil
	}
	accessible := r.flags.Accessible || os.Getenv("ACCESSIBLE") == "1"
	return r.deps.RunTUI(ctx, svc, cfg, cfgPath, tui.Options{
		In:         r.deps.In,
		Out:        r.deps.Out,
		Accessible: accessible,
		VaultFlags: tui.VaultOverrides{
			Vault:     r.flags.Vault,
			RootVault: r.flags.RootVault,
			CAVault:   r.flags.CAVault,
			SSHVault:  r.flags.SSHVault,
		},
		Connect: r.newServiceForConfig,
	})
}
