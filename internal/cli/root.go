package cli

import (
	"github.com/spf13/cobra"
)

// NewRootCmd builds the root goatwarden cobra command tree.
func NewRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "goatwarden",
		Short:         "Approval-gated secret Broker and execution CLI",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.AddCommand(newServerCmd())
	root.AddCommand(newListCmd())
	root.AddCommand(newRunCmd())
	root.AddCommand(newApproveCmd())
	root.AddCommand(newAdminCmd())
	root.AddCommand(newMCPCmd())
	return root
}
