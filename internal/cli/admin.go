package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
)

type adminConnFlags struct {
	brokerURL     string
	approverToken string
}

func (c *adminConnFlags) resolve() (brokerURL string, approverToken string, err error) {
	brokerURL = strings.TrimSpace(c.brokerURL)
	if brokerURL == "" {
		brokerURL = strings.TrimSpace(os.Getenv(envBrokerURL))
	}
	approverToken = strings.TrimSpace(c.approverToken)
	if approverToken == "" {
		approverToken = strings.TrimSpace(os.Getenv(envApproverToken))
	}
	if brokerURL == "" {
		return "", "", fmt.Errorf("broker URL is required (set --url or %s)", envBrokerURL)
	}
	if approverToken == "" {
		return "", "", fmt.Errorf("approver token is required (set --approver-token or %s)", envApproverToken)
	}
	return strings.TrimRight(brokerURL, "/"), approverToken, nil
}

func newAdminCmd() *cobra.Command {
	var conn adminConnFlags

	adminCmd := &cobra.Command{
		Use:   "admin",
		Short: "Approver administrative utilities for managing the Broker",
	}
	adminCmd.PersistentFlags().StringVar(&conn.brokerURL, "url", "", "Broker base URL (env: GOATWARDEN_URL)")
	adminCmd.PersistentFlags().StringVar(&conn.approverToken, "approver-token", "", "Approver bearer token (env: GOATWARDEN_APPROVER_TOKEN)")

	adminCmd.AddCommand(newAdminAgentsCmd(&conn))
	return adminCmd
}

func newAdminAgentsCmd(conn *adminConnFlags) *cobra.Command {
	agentsCmd := &cobra.Command{
		Use:   "agents",
		Short: "Create, list, and revoke Broker Agents",
	}

	agentsCmd.AddCommand(
		newAdminAgentsCreateCmd(conn),
		newAdminAgentsListCmd(conn),
		newAdminAgentsRevokeCmd(conn),
	)
	return agentsCmd
}

func newAdminAgentsCreateCmd(conn *adminConnFlags) *cobra.Command {
	var (
		name       string
		tags       []string
		jsonOutput bool
	)

	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a new Agent and print its API key once",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			name = strings.TrimSpace(name)
			if name == "" {
				return fmt.Errorf("--name is required")
			}

			brokerURL, approverToken, err := conn.resolve()
			if err != nil {
				return err
			}

			cleanedTags := make([]string, 0, len(tags))
			for _, t := range tags {
				if trimmed := strings.TrimSpace(t); trimmed != "" {
					cleanedTags = append(cleanedTags, trimmed)
				}
			}

			api := newBrokerAPI(brokerURL, approverToken)
			created, err := api.CreateAgent(cmd.Context(), name, cleanedTags)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if jsonOutput {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(created)
			}

			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintf(tw, "ID:\t%s\n", created.ID)
			_, _ = fmt.Fprintf(tw, "Name:\t%s\n", created.Name)
			_, _ = fmt.Fprintf(tw, "Tags:\t%s\n", strings.Join(created.Tags, ","))
			_, _ = fmt.Fprintf(tw, "Key Prefix:\t%s\n", created.KeyPrefix)
			_, _ = fmt.Fprintf(tw, "API Key:\t%s\n", created.APIKey)
			if err := tw.Flush(); err != nil {
				return err
			}
			_, err = fmt.Fprintln(out, "Store this API key securely; it will not be shown again.")
			return err
		},
	}

	cmd.Flags().StringVar(&name, "name", "", "Unique name for the Agent")
	cmd.Flags().StringArrayVar(&tags, "tag", nil, "Optional Agent tag (may be repeated)")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output created Agent as JSON")
	return cmd
}

func newAdminAgentsListCmd(conn *adminConnFlags) *cobra.Command {
	var jsonOutput bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List registered Agents without exposing API keys",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			brokerURL, approverToken, err := conn.resolve()
			if err != nil {
				return err
			}

			api := newBrokerAPI(brokerURL, approverToken)
			agents, err := api.ListAgents(cmd.Context())
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if jsonOutput {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(listAgentsPayload{Agents: agents})
			}

			if len(agents) == 0 {
				_, err := fmt.Fprintln(out, "No Agents found.")
				return err
			}

			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			if _, err := fmt.Fprintln(tw, "ID\tNAME\tTAGS\tKEY PREFIX\tSTATUS\tCREATED AT"); err != nil {
				return err
			}
			for _, ag := range agents {
				status := "active"
				if ag.RevokedAt != nil {
					status = "revoked"
				}
				if _, err := fmt.Fprintf(
					tw,
					"%s\t%s\t%s\t%s\t%s\t%s\n",
					ag.ID,
					ag.Name,
					strings.Join(ag.Tags, ","),
					ag.KeyPrefix,
					status,
					ag.CreatedAt.UTC().Format(time.RFC3339),
				); err != nil {
					return err
				}
			}
			return tw.Flush()
		},
	}

	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output Agents as JSON")
	return cmd
}

func newAdminAgentsRevokeCmd(conn *adminConnFlags) *cobra.Command {
	var jsonOutput bool

	cmd := &cobra.Command{
		Use:   "revoke <id>",
		Short: "Immediately revoke an Agent API key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			agentID := strings.TrimSpace(args[0])
			if agentID == "" {
				return fmt.Errorf("agent id is required")
			}

			brokerURL, approverToken, err := conn.resolve()
			if err != nil {
				return err
			}

			api := newBrokerAPI(brokerURL, approverToken)
			revoked, err := api.RevokeAgent(cmd.Context(), agentID)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if jsonOutput {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(revoked)
			}

			revokedAt := ""
			if revoked.RevokedAt != nil {
				revokedAt = revoked.RevokedAt.UTC().Format(time.RFC3339)
			}
			_, err = fmt.Fprintf(out, "Agent %s (%s) revoked at %s.\n", revoked.ID, revoked.Name, revokedAt)
			return err
		},
	}

	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output revoked Agent as JSON")
	return cmd
}
