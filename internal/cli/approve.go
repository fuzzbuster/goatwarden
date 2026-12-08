package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
)

func newApproveCmd() *cobra.Command {
	var conn adminConnFlags

	cmd := &cobra.Command{
		Use:   "approve",
		Short: "Inspect, allow, and deny Access Requests as an Approver",
	}
	cmd.PersistentFlags().StringVar(&conn.brokerURL, "url", "", "Broker base URL (env: GOATWARDEN_URL)")
	cmd.PersistentFlags().StringVar(&conn.approverToken, "approver-token", "", "Approver bearer token (env: GOATWARDEN_APPROVER_TOKEN)")

	cmd.AddCommand(
		newApproveListCmd(&conn),
		newApproveShowCmd(&conn),
		newApproveAllowCmd(&conn),
		newApproveDenyCmd(&conn),
	)
	return cmd
}

func newApproveListCmd(conn *adminConnFlags) *cobra.Command {
	var (
		status     string
		jsonOutput bool
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List Access Requests filtered by status (default: pending)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			brokerURL, approverToken, err := conn.resolve()
			if err != nil {
				return err
			}

			api := newBrokerAPI(brokerURL, approverToken)
			items, err := api.ListApprovals(cmd.Context(), status)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if jsonOutput {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(listApprovalsPayload{Approvals: items})
			}

			if len(items) == 0 {
				_, err := fmt.Fprintf(out, "No %s Access Requests found.\n", strings.TrimSpace(status))
				return err
			}

			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			if _, err := fmt.Fprintln(tw, "ID\tAGENT\tSTATUS\tRISK\tSECRETS\tCOMMAND/ACTION\tEXPIRES AT"); err != nil {
				return err
			}
			for _, item := range items {
				agentLabel := item.AgentName
				if agentLabel == "" {
					agentLabel = item.AgentID
				}
				riskLabel := strings.ToUpper(strings.TrimSpace(item.RiskLevel))
				if riskLabel == "" {
					riskLabel = "LOW"
				}
				if _, err := fmt.Fprintf(
					tw,
					"%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					item.ID,
					agentLabel,
					item.Status,
					riskLabel,
					strings.Join(item.SecretRefs, ","),
					formatRequestCommandOrAction(&item),
					item.ExpiresAt.UTC().Format(time.RFC3339),
				); err != nil {
					return err
				}
			}
			return tw.Flush()
		},
	}

	cmd.Flags().StringVar(&status, "status", "pending", "Filter by status (pending, approved, denied, expired, consumed, all)")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output Access Requests as JSON")
	return cmd
}

func newApproveShowCmd(conn *adminConnFlags) *cobra.Command {
	var jsonOutput bool

	cmd := &cobra.Command{
		Use:   "show <request-id>",
		Short: "Show full non-secret details and risk signals for an Access Request",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			reqID := strings.TrimSpace(args[0])
			if reqID == "" {
				return fmt.Errorf("request id is required")
			}
			brokerURL, approverToken, err := conn.resolve()
			if err != nil {
				return err
			}

			api := newBrokerAPI(brokerURL, approverToken)
			item, err := api.GetApproval(cmd.Context(), reqID)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if jsonOutput {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(item)
			}

			agentDisplay := item.AgentID
			if item.AgentName != "" {
				agentDisplay = fmt.Sprintf("%s (%s)", item.AgentName, item.AgentID)
			}
			riskLabel := strings.ToUpper(strings.TrimSpace(item.RiskLevel))
			if riskLabel == "" {
				riskLabel = "LOW"
			}

			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintf(tw, "ID:\t%s\n", item.ID)
			_, _ = fmt.Fprintf(tw, "Status:\t%s\n", item.Status)
			_, _ = fmt.Fprintf(tw, "Agent:\t%s\n", agentDisplay)
			if len(item.AgentTags) > 0 {
				_, _ = fmt.Fprintf(tw, "Agent Tags:\t%s\n", strings.Join(item.AgentTags, ","))
			}
			_, _ = fmt.Fprintf(tw, "Mode:\t%s\n", item.Mode)
			_, _ = fmt.Fprintf(tw, "Risk:\t%s\n", riskLabel)
			if len(item.RiskReasons) > 0 {
				_, _ = fmt.Fprintf(tw, "Risk Signals:\t%s\n", strings.Join(item.RiskReasons, "; "))
			}
			_, _ = fmt.Fprintf(tw, "Secret Refs:\t%s\n", strings.Join(item.SecretRefs, ", "))
			_, _ = fmt.Fprintf(tw, "Command/Action:\t%s\n", formatRequestCommandOrAction(item))
			if item.Reason != nil && strings.TrimSpace(*item.Reason) != "" {
				_, _ = fmt.Fprintf(tw, "Reason:\t%s\n", strings.TrimSpace(*item.Reason))
			}
			if item.ClientIP != "" {
				_, _ = fmt.Fprintf(tw, "Client IP:\t%s\n", item.ClientIP)
			}
			if item.Status == "pending" {
				leaseInfo := "no"
				if item.AllowLease {
					if item.MaxLeaseTTLSeconds > 0 {
						leaseInfo = fmt.Sprintf("yes (max TTL %s)", (time.Duration(item.MaxLeaseTTLSeconds) * time.Second).String())
					} else {
						leaseInfo = "yes"
					}
				}
				_, _ = fmt.Fprintf(tw, "Allow Lease:\t%s\n", leaseInfo)
			}
			if !item.CreatedAt.IsZero() {
				_, _ = fmt.Fprintf(tw, "Created At:\t%s\n", item.CreatedAt.UTC().Format(time.RFC3339))
			}
			_, _ = fmt.Fprintf(tw, "Expires At:\t%s\n", item.ExpiresAt.UTC().Format(time.RFC3339))
			if item.DecidedAt != nil {
				_, _ = fmt.Fprintf(tw, "Decided At:\t%s\n", item.DecidedAt.UTC().Format(time.RFC3339))
			}
			if item.ApproverID != nil && strings.TrimSpace(*item.ApproverID) != "" {
				_, _ = fmt.Fprintf(tw, "Approver:\t%s\n", strings.TrimSpace(*item.ApproverID))
			}
			if item.DecisionNote != nil && strings.TrimSpace(*item.DecisionNote) != "" {
				_, _ = fmt.Fprintf(tw, "Decision Note:\t%s\n", strings.TrimSpace(*item.DecisionNote))
			}
			if item.Grant != nil {
				_, _ = fmt.Fprintf(tw, "Grant:\t%s (%s, remaining %d/%d, expires %s)\n",
					item.Grant.ID,
					item.Grant.Mode,
					item.Grant.RemainingUses,
					item.Grant.MaxUses,
					item.Grant.ExpiresAt.UTC().Format(time.RFC3339),
				)
				if item.Grant.ScopeCommandPattern != nil && strings.TrimSpace(*item.Grant.ScopeCommandPattern) != "" {
					_, _ = fmt.Fprintf(tw, "Grant Scope:\t%s\n", strings.TrimSpace(*item.Grant.ScopeCommandPattern))
				}
			}
			return tw.Flush()
		},
	}

	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output Access Request as JSON")
	return cmd
}

func newApproveAllowCmd(conn *adminConnFlags) *cobra.Command {
	var (
		leaseTTL   time.Duration
		maxUses    int
		scope      string
		note       string
		jsonOutput bool
	)

	cmd := &cobra.Command{
		Use:   "allow <request-id>",
		Short: "Approve a pending Access Request (one-shot by default, or reusable Lease with --lease)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			reqID := strings.TrimSpace(args[0])
			if reqID == "" {
				return fmt.Errorf("request id is required")
			}
			if leaseTTL < 0 {
				return fmt.Errorf("--lease must be a positive duration")
			}
			if maxUses < 0 {
				return fmt.Errorf("--max-uses must not be negative")
			}
			scope = strings.TrimSpace(scope)
			if leaseTTL == 0 && (maxUses > 0 || scope != "") {
				return fmt.Errorf("--max-uses and --scope require --lease <duration>")
			}

			brokerURL, approverToken, err := conn.resolve()
			if err != nil {
				return err
			}

			body := decisionPayload{
				Note: strings.TrimSpace(note),
			}
			if leaseTTL > 0 {
				body.GrantMode = "lease"
				body.LeaseTTL = leaseTTL.String()
				body.MaxUses = maxUses
				body.ScopeCommandPattern = scope
			} else {
				body.GrantMode = "one_shot"
			}

			api := newBrokerAPI(brokerURL, approverToken)
			approved, err := api.ApproveRequest(cmd.Context(), reqID, body)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if jsonOutput {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(approved)
			}

			if approved.Grant != nil && approved.Grant.Mode == "lease" {
				scopeStr := "*"
				if approved.Grant.ScopeCommandPattern != nil && strings.TrimSpace(*approved.Grant.ScopeCommandPattern) != "" {
					scopeStr = strings.TrimSpace(*approved.Grant.ScopeCommandPattern)
				}
				_, err = fmt.Fprintf(
					out,
					"Approved Access Request %s with Lease Grant %s (remaining %d/%d, scope %s, expires %s).\n",
					approved.ID,
					approved.Grant.ID,
					approved.Grant.RemainingUses,
					approved.Grant.MaxUses,
					scopeStr,
					approved.Grant.ExpiresAt.UTC().Format(time.RFC3339),
				)
				return err
			}
			if approved.Grant != nil {
				_, err = fmt.Fprintf(
					out,
					"Approved Access Request %s with one_shot Grant %s (expires %s).\n",
					approved.ID,
					approved.Grant.ID,
					approved.Grant.ExpiresAt.UTC().Format(time.RFC3339),
				)
				return err
			}
			_, err = fmt.Fprintf(out, "Approved Access Request %s.\n", approved.ID)
			return err
		},
	}

	cmd.Flags().DurationVar(&leaseTTL, "lease", 0, "Issue a reusable Lease Grant with the given TTL (e.g., 15m, 1h)")
	cmd.Flags().IntVar(&maxUses, "max-uses", 0, "Maximum redemptions allowed for a Lease Grant (requires --lease)")
	cmd.Flags().StringVar(&scope, "scope", "", "Optional Lease command scope (e.g., cmd:psql, exact:..., regex:..., or *; requires --lease)")
	cmd.Flags().StringVar(&note, "note", "", "Optional approval note recorded in the Audit Event")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output approved Access Request as JSON")
	return cmd
}

func newApproveDenyCmd(conn *adminConnFlags) *cobra.Command {
	var (
		note       string
		jsonOutput bool
	)

	cmd := &cobra.Command{
		Use:   "deny <request-id>",
		Short: "Deny a pending Access Request",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			reqID := strings.TrimSpace(args[0])
			if reqID == "" {
				return fmt.Errorf("request id is required")
			}

			brokerURL, approverToken, err := conn.resolve()
			if err != nil {
				return err
			}

			api := newBrokerAPI(brokerURL, approverToken)
			denied, err := api.DenyRequest(cmd.Context(), reqID, strings.TrimSpace(note))
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if jsonOutput {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(denied)
			}

			if denied.DecisionNote != nil && strings.TrimSpace(*denied.DecisionNote) != "" {
				_, err = fmt.Fprintf(out, "Denied Access Request %s (%s).\n", denied.ID, strings.TrimSpace(*denied.DecisionNote))
				return err
			}
			_, err = fmt.Fprintf(out, "Denied Access Request %s.\n", denied.ID)
			return err
		},
	}

	cmd.Flags().StringVar(&note, "note", "", "Optional denial reason recorded in the Audit Event")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output denied Access Request as JSON")
	return cmd
}

func formatRequestCommandOrAction(item *accessRequestResponse) string {
	if item == nil {
		return "-"
	}
	if item.Mode == "cli" && len(item.Command) > 0 {
		return strings.Join(item.Command, " ")
	}
	if item.Action != nil && strings.TrimSpace(*item.Action) != "" {
		return strings.TrimSpace(*item.Action)
	}
	return "-"
}
