package cli

import (
	"github.com/spf13/cobra"
)

func newUICmd(rt *appRuntime) *cobra.Command {
	return &cobra.Command{
		Use:     "ui",
		Aliases: []string{"interactive"},
		Short:   "Launch the interactive terminal UI",
		RunE: func(cmd *cobra.Command, args []string) error {
			return rt.launchUI(cmd.Context())
		},
	}
}
