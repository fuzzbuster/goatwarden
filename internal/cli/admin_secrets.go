package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/goatwarden/goatwarden/internal/provider/local"
	"github.com/goatwarden/goatwarden/internal/secretinput"
	"github.com/spf13/cobra"
)

func newAdminSecretsCmd(conn *adminConnFlags) *cobra.Command {
	cmd := &cobra.Command{Use: "secrets", Short: "Manage encrypted local secrets"}
	cmd.AddCommand(newAdminSecretsListCmd(conn), newAdminSecretsShowCmd(conn), newAdminSecretsSetCmd(conn),
		newAdminSecretsDeleteCmd(conn), newAdminSecretsRevealCmd(conn), newAdminSecretsImportCmd(conn))
	return cmd
}

func adminSecretsAPI(conn *adminConnFlags) (*brokerAPI, error) {
	brokerURL, token, err := conn.resolve()
	if err != nil {
		return nil, err
	}
	return newBrokerAPI(brokerURL, token), nil
}

func secretRefArgs(cmd *cobra.Command, args []string) error {
	if err := cobra.ExactArgs(1)(cmd, args); err != nil {
		return err
	}
	if !local.SafeRef(args[0]) {
		return errors.New("a valid secret reference is required")
	}
	return nil
}

func newAdminSecretsListCmd(conn *adminConnFlags) *cobra.Command {
	var namespace, query string
	var jsonOutput bool
	cmd := &cobra.Command{
		Use: "list", Short: "List secret metadata without values", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			api, err := adminSecretsAPI(conn)
			if err != nil {
				return err
			}
			secrets, err := api.ListAdminSecrets(cmd.Context(), namespace, query)
			if err != nil {
				return err
			}
			if jsonOutput {
				return writeSecretJSON(cmd.OutOrStdout(), adminSecretsPayload{Secrets: secrets})
			}
			return writeSecretMetadata(cmd.OutOrStdout(), secrets)
		},
	}
	cmd.Flags().StringVar(&namespace, "namespace", "", "Filter by Namespace")
	cmd.Flags().StringVar(&query, "query", "", "Filter by secret reference or key")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output metadata as JSON")
	return cmd
}

func newAdminSecretsShowCmd(conn *adminConnFlags) *cobra.Command {
	return &cobra.Command{
		Use: "show <ref>", Short: "Show secret metadata without its value", Args: secretRefArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			api, err := adminSecretsAPI(conn)
			if err != nil {
				return err
			}
			metadata, err := api.GetAdminSecret(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return writeSecretMetadata(cmd.OutOrStdout(), []local.Metadata{*metadata})
		},
	}
}

func newAdminSecretsSetCmd(conn *adminConnFlags) *cobra.Command {
	var file, kind string
	var expectedVersion int64
	cmd := &cobra.Command{
		Use: "set <ref>", Short: "Write a secret from stdin or a file with version checking",
		Long: "Write a secret from stdin or --file. Input bytes are preserved, including trailing newlines. Use --expected-version 0 to create; use the current version to update. Secret values cannot be supplied as command arguments.",
		Args: secretRefArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if kind != local.KindSecret && kind != local.KindTOTP {
				return errors.New("kind must be secret or totp")
			}
			if expectedVersion < 0 {
				return errors.New("expected version must be nonnegative")
			}
			api, err := adminSecretsAPI(conn)
			if err != nil {
				return err
			}
			data, err := readSecretFile(cmd.InOrStdin(), file)
			if err != nil {
				return err
			}
			defer clear(data)
			if len(data) == 0 {
				return errors.New("secret value must not be empty")
			}
			if !utf8.Valid(data) {
				return errors.New("secret input must be UTF-8")
			}
			result, err := api.SetAdminSecret(cmd.Context(), local.Entry{SecretRef: args[0], Kind: kind, Value: string(data), ExpectedVersion: &expectedVersion})
			if err != nil {
				return err
			}
			return writeSecretResult(cmd.OutOrStdout(), result)
		},
	}
	cmd.Flags().StringVar(&kind, "kind", local.KindSecret, "Secret kind: secret or totp")
	cmd.Flags().Int64Var(&expectedVersion, "expected-version", 0, "Required current version; 0 creates a new entry")
	cmd.Flags().StringVar(&file, "file", "", "Read value from this file; omitted or - reads stdin (maximum 1 MiB)")
	_ = cmd.MarkFlagRequired("expected-version")
	return cmd
}

func newAdminSecretsDeleteCmd(conn *adminConnFlags) *cobra.Command {
	var expectedVersion int64
	cmd := &cobra.Command{
		Use: "delete <ref>", Short: "Delete a secret with explicit version checking", Args: secretRefArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if expectedVersion < 0 {
				return errors.New("expected version must be nonnegative")
			}
			api, err := adminSecretsAPI(conn)
			if err != nil {
				return err
			}
			result, err := api.DeleteAdminSecret(cmd.Context(), args[0], expectedVersion)
			if err != nil {
				return err
			}
			return writeSecretResult(cmd.OutOrStdout(), result)
		},
	}
	cmd.Flags().Int64Var(&expectedVersion, "expected-version", 0, "Required current secret version")
	_ = cmd.MarkFlagRequired("expected-version")
	return cmd
}

func newAdminSecretsRevealCmd(conn *adminConnFlags) *cobra.Command {
	var purpose string
	var jsonOutput bool
	cmd := &cobra.Command{
		Use: "reveal <ref>", Short: "Explicitly print a secret value or current TOTP code", Args: secretRefArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if purpose != "view" && purpose != "copy" {
				return errors.New("purpose must be view or copy")
			}
			api, err := adminSecretsAPI(conn)
			if err != nil {
				return err
			}
			result, err := api.RevealAdminSecret(cmd.Context(), args[0], purpose)
			if err != nil {
				return err
			}
			if result.Kind == local.KindTOTP {
				result.Value = ""
			}
			if jsonOutput {
				return writeSecretJSON(cmd.OutOrStdout(), result)
			}
			if result.Kind == local.KindTOTP {
				if result.ValidUntil == nil {
					return errors.New("broker returned an invalid TOTP response")
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\nValid until: %s\n", result.Code, result.ValidUntil.UTC().Format(time.RFC3339))
			} else {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), result.Value)
			}
			return err
		},
	}
	cmd.Flags().StringVar(&purpose, "purpose", "view", "Audited purpose: view or copy")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output the revealed value or code and expiry as JSON")
	return cmd
}

func newAdminSecretsImportCmd(conn *adminConnFlags) *cobra.Command {
	var file, format, namespace string
	var dryRun, jsonOutput bool
	cmd := &cobra.Command{
		Use: "import", Short: "Incrementally import JSON or env secrets without printing values", Args: cobra.NoArgs,
		Long: "Import stdin or --file (maximum 1 MiB). JSON accepts {\"entries\":[{\"secret_ref\":\"prod/KEY\",\"kind\":\"secret\",\"value\":\"...\",\"expected_version\":0}]}. Omit expected_version for an upsert. Env imports require --namespace, support quoting and comments, and never expand variables. Empty values and duplicate references are rejected. --dry-run previews changes without writing secrets.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if format != "json" && format != "env" {
				return errors.New("format must be json or env")
			}
			api, err := adminSecretsAPI(conn)
			if err != nil {
				return err
			}
			data, err := readSecretFile(cmd.InOrStdin(), file)
			if err != nil {
				return err
			}
			defer clear(data)
			entries, err := secretinput.Parse(data, format, namespace)
			if err != nil {
				return err
			}
			defer clear(entries)
			result, err := api.ImportAdminSecrets(cmd.Context(), entries, dryRun)
			if err != nil {
				return err
			}
			if jsonOutput {
				return writeSecretJSON(cmd.OutOrStdout(), result)
			}
			out := cmd.OutOrStdout()
			if _, err := fmt.Fprintf(out, "Operation %s: created=%d updated=%d unchanged=%d dry_run=%t\n", result.OperationID, result.Created, result.Updated, result.Unchanged, result.DryRun); err != nil {
				return err
			}
			for _, entry := range result.Entries {
				if err := writeSecretResult(out, &entry); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "Read import from this file; omitted or - reads stdin")
	cmd.Flags().StringVar(&format, "format", "json", "Input format: json or env")
	cmd.Flags().StringVar(&namespace, "namespace", "", "Required Namespace for env imports")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview the import without changing secrets")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output import results as JSON without secret values")
	return cmd
}

func readSecretFile(stdin io.Reader, path string) ([]byte, error) {
	if path == "" || path == "-" {
		return secretinput.Read(stdin)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("could not open secret input file")
	}
	defer file.Close()
	return secretinput.Read(file)
}

func writeSecretJSON(out io.Writer, value any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

func writeSecretMetadata(out io.Writer, secrets []local.Metadata) error {
	if len(secrets) == 0 {
		_, err := fmt.Fprintln(out, "No secrets found.")
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "REFERENCE\tKIND\tVERSION\tUPDATED AT"); err != nil {
		return err
	}
	for _, secret := range secrets {
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%d\t%s\n", secret.SecretRef, secret.Kind, secret.Version, secret.UpdatedAt.UTC().Format(time.RFC3339)); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func writeSecretResult(out io.Writer, result *local.Result) error {
	_, err := fmt.Fprintf(out, "%s\t%s\tversion %d -> %d\toperation %s\n", result.SecretRef, result.Result, result.PreviousVersion, result.Version, result.OperationID)
	return err
}
