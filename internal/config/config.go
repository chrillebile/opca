package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/chrillebile/opca/internal/fsutil"
	"gopkg.in/yaml.v3"
)

// SSHProfile defines reusable parameters for `opca ssh login`.
type SSHProfile struct {
	CA            string   `yaml:"ca,omitempty" json:"ca,omitempty"`
	Vault         string   `yaml:"vault,omitempty" json:"vault,omitempty"`
	PubKey        string   `yaml:"pub_key,omitempty" json:"pub_key,omitempty"`
	Principals    []string `yaml:"principals,omitempty" json:"principals,omitempty"`
	KeyID         string   `yaml:"key_id,omitempty" json:"key_id,omitempty"`
	TTL           string   `yaml:"ttl,omitempty" json:"ttl,omitempty"`
	Out           string   `yaml:"out,omitempty" json:"out,omitempty"`
	Extensions    []string `yaml:"extensions,omitempty" json:"extensions,omitempty"`
	NoDefaultExt  bool     `yaml:"no_default_extensions,omitempty" json:"no_default_extensions,omitempty"`
	ForceCommand  string   `yaml:"force_command,omitempty" json:"force_command,omitempty"`
	SourceAddress []string `yaml:"source_address,omitempty" json:"source_address,omitempty"`
	Hosts         []string `yaml:"hosts,omitempty" json:"hosts,omitempty"`
}

// Config holds persistent CLI/TUI defaults for opca.
type Config struct {
	AuthMode         string                `yaml:"auth_mode,omitempty" json:"auth_mode,omitempty"`
	Account          string                `yaml:"account,omitempty" json:"account,omitempty"`
	Vault            string                `yaml:"vault,omitempty" json:"vault,omitempty"`
	RootVault        string                `yaml:"root_vault,omitempty" json:"root_vault,omitempty"`
	CAVault          string                `yaml:"ca_vault,omitempty" json:"ca_vault,omitempty"`
	SSHVault         string                `yaml:"ssh_vault,omitempty" json:"ssh_vault,omitempty"`
	DefaultCA        string                `yaml:"default_ca,omitempty" json:"default_ca,omitempty"`
	DefaultSSHUserCA string                `yaml:"default_ssh_user_ca,omitempty" json:"default_ssh_user_ca,omitempty"`
	SSHProfiles      map[string]SSHProfile `yaml:"ssh_profiles,omitempty" json:"ssh_profiles,omitempty"`
}

// DefaultPath returns the standard opca config file location (~/.config/opca/config.yaml).
func DefaultPath() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "opca", "config.yaml"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "opca", "config.yaml"), nil
}

// LoadFile reads config from path without overlaying OPCA_* environment variables.
func LoadFile(path string) (*Config, error) {
	cfg := &Config{AuthMode: "auto"}
	if strings.TrimSpace(path) == "" {
		var err error
		path, err = DefaultPath()
		if err != nil {
			return cfg, nil
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	if cfg.AuthMode == "" {
		cfg.AuthMode = "auto"
	}
	return cfg, nil
}

// Load reads config from path and overlays OPCA_* environment variables.
func Load(path string) (*Config, error) {
	cfg, err := LoadFile(path)
	if err != nil {
		return nil, err
	}
	ApplyEnv(cfg)
	return cfg, nil
}

// Save writes cfg to path atomically with 0600 permissions.
func Save(path string, cfg *Config) error {
	if strings.TrimSpace(path) == "" {
		var err error
		path, err = DefaultPath()
		if err != nil {
			return err
		}
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	return fsutil.WriteFileAtomic(path, data, 0o600, true)
}

// ApplyEnv overlays OPCA_* environment variables onto cfg.
func ApplyEnv(cfg *Config) {
	if v := strings.TrimSpace(os.Getenv("OPCA_AUTH")); v != "" {
		cfg.AuthMode = v
	}
	if v := strings.TrimSpace(os.Getenv("OPCA_ACCOUNT")); v != "" {
		cfg.Account = v
	}
	if v := strings.TrimSpace(os.Getenv("OPCA_VAULT")); v != "" {
		cfg.Vault = v
	}
	if v := strings.TrimSpace(os.Getenv("OPCA_ROOT_VAULT")); v != "" {
		cfg.RootVault = v
	}
	if v := strings.TrimSpace(os.Getenv("OPCA_CA_VAULT")); v != "" {
		cfg.CAVault = v
	}
	if v := strings.TrimSpace(os.Getenv("OPCA_SSH_VAULT")); v != "" {
		cfg.SSHVault = v
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// EffectiveRootVault resolves the target vault for Root CA operations.
func (c *Config) EffectiveRootVault(flagRoot, flagVault string) string {
	return firstNonEmpty(flagRoot, flagVault, c.RootVault, c.CAVault, c.Vault)
}

// EffectiveCAVault resolves the target vault for Intermediate CA and X.509 certificate operations.
func (c *Config) EffectiveCAVault(flagCA, flagVault string) string {
	return firstNonEmpty(flagCA, flagVault, c.CAVault, c.Vault)
}

// EffectiveSSHVault resolves the target vault for SSH CA and certificate operations.
func (c *Config) EffectiveSSHVault(flagSSH, flagVault string) string {
	return firstNonEmpty(flagSSH, flagVault, c.SSHVault, c.Vault)
}
