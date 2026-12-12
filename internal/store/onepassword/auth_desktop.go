//go:build cgo || windows

package onepassword

import (
	"fmt"
	"strings"

	sdk "github.com/1password/onepassword-sdk-go"
)

func desktopAuthOption(accountName string) (sdk.ClientOption, error) {
	acct := strings.TrimSpace(accountName)
	if acct == "" {
		return nil, fmt.Errorf("1Password desktop app authentication requires an account name (--account / OPCA_ACCOUNT, matching the account name in 1Password sidebar), or set OP_SERVICE_ACCOUNT_TOKEN")
	}
	return sdk.WithDesktopAppIntegration(acct), nil
}
