//go:build !cgo && !windows

package onepassword

import (
	"fmt"

	sdk "github.com/1password/onepassword-sdk-go"
)

func desktopAuthOption(_ string) (sdk.ClientOption, error) {
	return nil, fmt.Errorf("1Password desktop app integration is unavailable in static (CGO_ENABLED=0) builds; use service-account auth with OP_SERVICE_ACCOUNT_TOKEN or build with CGO_ENABLED=1")
}
