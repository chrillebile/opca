package onepassword

import (
	"context"
	"fmt"
	"os"
	"strings"

	sdk "github.com/1password/onepassword-sdk-go"
)

// AuthMode controls how the 1Password SDK authenticates.
type AuthMode string

const (
	AuthModeAuto           AuthMode = "auto"
	AuthModeDesktop        AuthMode = "desktop"
	AuthModeServiceAccount AuthMode = "service-account"
)

// ParseAuthMode validates an authentication mode string.
func ParseAuthMode(raw string) (AuthMode, error) {
	m := AuthMode(strings.ToLower(strings.TrimSpace(raw)))
	if m == "" {
		return AuthModeAuto, nil
	}
	switch m {
	case AuthModeAuto, AuthModeDesktop, AuthModeServiceAccount:
		return m, nil
	default:
		return "", fmt.Errorf("unsupported auth mode %q (supported: auto, desktop, service-account)", raw)
	}
}

// ClientConfig configures the 1Password SDK client.
type ClientConfig struct {
	AuthMode            AuthMode
	ServiceAccountToken string
	DesktopAccountName  string
	Version             string
}

// NewClient initializes an authenticated official 1Password Go SDK client.
func NewClient(ctx context.Context, cfg ClientConfig) (*sdk.Client, error) {
	mode := cfg.AuthMode
	if mode == "" {
		mode = AuthModeAuto
	}

	token := strings.TrimSpace(cfg.ServiceAccountToken)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("OP_SERVICE_ACCOUNT_TOKEN"))
	}

	version := strings.TrimSpace(cfg.Version)
	if version == "" {
		version = "v0.1.0"
	}

	var authOpt sdk.ClientOption
	switch mode {
	case AuthModeServiceAccount:
		if token == "" {
			return nil, fmt.Errorf("service-account auth selected but OP_SERVICE_ACCOUNT_TOKEN is not set")
		}
		authOpt = sdk.WithServiceAccountToken(token)
	case AuthModeDesktop:
		var err error
		authOpt, err = desktopAuthOption(cfg.DesktopAccountName)
		if err != nil {
			return nil, err
		}
	case AuthModeAuto:
		if token != "" {
			authOpt = sdk.WithServiceAccountToken(token)
		} else {
			var err error
			authOpt, err = desktopAuthOption(cfg.DesktopAccountName)
			if err != nil {
				return nil, err
			}
		}
	default:
		return nil, fmt.Errorf("unsupported auth mode %q", mode)
	}

	client, err := sdk.NewClient(
		ctx,
		authOpt,
		sdk.WithIntegrationInfo("opca", version),
	)
	if err != nil {
		return nil, fmt.Errorf("initialize 1Password SDK client: %w", err)
	}
	return client, nil
}
