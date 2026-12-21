package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/spf13/cobra"
)

func newAdminAuditCmd(conn *adminConnFlags) *cobra.Command {
	var secretRef, eventType, agent string
	var limit, offset int
	var jsonOutput bool
	cmd := &cobra.Command{Use: "audit", Short: "Inspect Broker Audit Events"}
	list := &cobra.Command{
		Use: "list", Short: "List Audit Events with filters and pagination", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 0 || offset < 0 {
				return errors.New("limit and offset must be nonnegative")
			}
			api, err := adminSecretsAPI(conn)
			if err != nil {
				return err
			}
			result, err := api.ListAuditEvents(cmd.Context(), secretRef, eventType, agent, limit, offset)
			if err != nil {
				return err
			}
			if jsonOutput {
				return writeSecretJSON(cmd.OutOrStdout(), result)
			}
			out := cmd.OutOrStdout()
			if _, err := fmt.Fprintf(out, "Total %d; limit %d; offset %d; has_more=%t\n", result.Total, result.Limit, result.Offset, result.HasMore); err != nil {
				return err
			}
			tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
			if _, err := fmt.Fprintln(tw, "ID\tTIME\tEVENT\tACTOR\tREFERENCES\tRESULT"); err != nil {
				return err
			}
			for _, event := range result.Events {
				outcome, _ := event.Metadata["result"].(string)
				if event.Decision != nil {
					outcome = *event.Decision
				}
				if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", event.ID, event.CreatedAt.UTC().Format(time.RFC3339), event.EventType, event.ActorID, strings.Join(event.SecretRefs, ","), outcome); err != nil {
					return err
				}
			}
			return tw.Flush()
		},
	}
	list.Flags().StringVar(&secretRef, "secret-ref", "", "Filter by Secret Reference")
	list.Flags().StringVar(&eventType, "event-type", "", "Filter by event type; multiple types may be comma-separated")
	list.Flags().StringVar(&agent, "agent", "", "Filter by Agent ID or name")
	list.Flags().IntVar(&limit, "limit", 50, "Page size (Broker maximum 200; 0 uses Broker default)")
	list.Flags().IntVar(&offset, "offset", 0, "Number of events to skip")
	list.Flags().BoolVar(&jsonOutput, "json", false, "Output Audit Events and pagination as JSON")
	cmd.AddCommand(list)
	return cmd
}

func (a *brokerAPI) ListAuditEvents(ctx context.Context, secretRef, eventType, agent string, limit, offset int) (*broker.AuditListResponse, error) {
	var result broker.AuditListResponse
	resp, err := a.http.R().SetContext(ctx).SetQueryParams(map[string]string{
		"secret_ref": secretRef, "event_type": eventType, "agent": agent,
		"limit": strconv.Itoa(limit), "offset": strconv.Itoa(offset),
	}).SetResult(&result).Get("/v1/audit")
	if err != nil {
		return nil, errors.New("audit listing request failed")
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, fmt.Errorf("audit listing request rejected (HTTP %d)", resp.StatusCode())
	}
	if result.Events == nil {
		result.Events = []broker.AuditEventView{}
	}
	return &result, nil
}
