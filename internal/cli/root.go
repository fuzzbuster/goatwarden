package cli

import (
	"github.com/spf13/cobra"

	"github.com/goatwarden/goatwarden/internal/version"
)

// NewRootCmd builds the root goatwarden cobra command tree.
func NewRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "goatwarden",
		Short:         "Approval-gated secret Broker and execution CLI",
		Version:       version.Current().String(),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetVersionTemplate("{{.Version}}\n")

	root.AddCommand(newServerCmd())
	root.AddCommand(newListCmd())
	root.AddCommand(newRunCmd())
	root.AddCommand(newApproveCmd())
	root.AddCommand(newAdminCmd())
	root.AddCommand(newMCPCmd())
	root.AddCommand(newVersionCmd())
	return root
}
