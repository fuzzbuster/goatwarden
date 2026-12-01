package cli

import (
	"encoding/json"
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"
)

func newListCmd() *cobra.Command {
	var conn agentConnFlags
	var jsonOutput bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List Secret References permitted for this Agent",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			brokerURL, agentKey, err := conn.resolve()
			if err != nil {
				return err
			}

			api := newBrokerAPI(brokerURL, agentKey)
			secrets, err := api.ListSecrets(cmd.Context())
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if jsonOutput {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(listSecretsPayload{Secrets: secrets})
			}

			if len(secrets) == 0 {
				_, err := fmt.Fprintln(out, "No permitted Secret References found.")
				return err
			}

			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			if _, err := fmt.Fprintln(tw, "SECRET REF\tPOLICY"); err != nil {
				return err
			}
			for _, s := range secrets {
				if _, err := fmt.Fprintf(tw, "%s\t%s\n", s.SecretRef, s.Policy); err != nil {
					return err
				}
			}
			return tw.Flush()
		},
	}

	bindAgentConnFlags(cmd, &conn)
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output permitted Secret References as JSON")
	return cmd
}
