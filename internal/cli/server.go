package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/goatwarden/goatwarden/internal/api"
	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/notifier"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
	"github.com/goatwarden/goatwarden/internal/webui"
	"github.com/spf13/cobra"
)

func newServerCmd() *cobra.Command {
	var configPath string

	cmd := &cobra.Command{
		Use:   "server",
		Short: "Run the Goatwarden Broker HTTP server",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if configPath == "" {
				return fmt.Errorf("--config flag is required")
			}
			cfg, err := config.Load(configPath)
			if err != nil {
				return err
			}
			return runServer(cmd.Context(), cfg)
		},
	}

	cmd.Flags().StringVarP(&configPath, "config", "c", "", "Path to Broker YAML configuration file")
	return cmd
}

func runServer(parentCtx context.Context, cfg *config.Config) error {
	logger := newLogger(cfg.Log.Level)

	ctx, stop := signal.NotifyContext(parentCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := entstore.OpenSQLite(ctx, cfg.Database.Path)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	clk := clock.RealClock{}
	srv, err := BuildServer(cfg, st, clk, logger)
	if err != nil {
		return err
	}

	srv.Service().StartExpiryLoop(ctx, time.Second)

	httpServer := &http.Server{
		Addr:              cfg.Server.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("goatwarden broker listening", "addr", cfg.Server.ListenAddr, "db", cfg.Database.Path)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutting down goatwarden broker")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutdownCtx)
	}
}

// BuildServer constructs a Goatwarden Broker domain Service, wraps it in the
// Echo REST API Server, and mounts the embedded HTMX Web UI.
func BuildServer(cfg *config.Config, st store.Store, clk clock.Clock, logger *slog.Logger) (*api.Server, error) {
	secretProvider, err := BuildSecretProvider(cfg.Provider, clk)
	if err != nil {
		return nil, err
	}

	policyEngine, err := cfg.Policy.BuildEngine()
	if err != nil {
		return nil, err
	}

	pendingNotifier, err := BuildPendingNotifier(cfg.Notifiers, cfg.Server.ExternalURL, clk, logger)
	if err != nil {
		return nil, err
	}

	svc, err := broker.New(broker.Options{
		Store:                     st,
		Provider:                  secretProvider,
		Policy:                    policyEngine,
		Namespaces:                cfg.Provider.ConfiguredNamespaces(),
		Clock:                     clk,
		Logger:                    logger,
		Notifier:                  pendingNotifier,
		Approvers:                 cfg.Approvers,
		RequestDefaultTTL:         cfg.Server.RequestDefaultTTL,
		RequestMaxTTL:             cfg.Server.RequestMaxTTL,
		GrantTTL:                  cfg.Server.GrantTTL,
		MaxPendingPerAgent:        cfg.Server.MaxPendingPerAgent,
		RequestRateLimitPerMinute: cfg.Server.RequestRateLimitPerMinute,
		RequestRateLimitBurst:     cfg.Server.RequestRateLimitBurst,
	})
	if err != nil {
		return nil, err
	}

	srv, err := api.New(svc, api.Options{Logger: logger})
	if err != nil {
		return nil, err
	}

	cookieSecure := cfg.Web.IsCookieSecure()
	if err := webui.Register(srv, webui.Options{
		SessionSecret:           cfg.Web.SessionSecret,
		CookieSecure:            &cookieSecure,
		SessionTTL:              cfg.Web.SessionTTL,
		LoginRateLimitPerMinute: cfg.Server.LoginRateLimitPerMinute,
		LoginRateLimitBurst:     cfg.Server.LoginRateLimitBurst,
		Logger:                  logger,
	}); err != nil {
		return nil, err
	}

	return srv, nil
}

// BuildSecretProvider constructs the configured SecretProvider implementation from YAML config.
func BuildSecretProvider(cfg config.ProviderConfig, clk clock.Clock) (provider.SecretProvider, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Type)) {
	case "", "memory":
		return provider.NewMemoryProvider(cfg.Static), nil
	case "infisical":
		namespaces := make(map[string]provider.InfisicalNamespace, len(cfg.Namespaces))
		for name, ns := range cfg.Namespaces {
			namespaces[name] = provider.InfisicalNamespace{
				WorkspaceID: ns.WorkspaceID,
				Environment: ns.Environment,
				SecretPath:  ns.SecretPath,
			}
		}
		return provider.NewInfisicalProvider(provider.InfisicalOptions{
			BaseURL:      cfg.Infisical.BaseURL,
			ClientID:     cfg.Infisical.ClientID,
			ClientSecret: cfg.Infisical.ClientSecret,
			Namespaces:   namespaces,
			Clock:        clk,
		})
	default:
		return nil, fmt.Errorf("unsupported secret provider type %q", cfg.Type)
	}
}

// BuildPendingNotifier constructs the configured outbound Notifiers and wraps
// them in a multi-Notifier fan-out Dispatcher implementing broker.PendingNotifier.
// Returns nil when no Notifiers are configured.
func BuildPendingNotifier(
	cfg config.NotifiersConfig,
	externalURL string,
	clk clock.Clock,
	logger *slog.Logger,
) (broker.PendingNotifier, error) {
	var targets []notifier.Notifier

	for i, wh := range cfg.Webhooks {
		name := strings.TrimSpace(wh.Name)
		if name == "" {
			name = fmt.Sprintf("webhook-%d", i+1)
		}
		timeout := wh.Timeout
		if timeout <= 0 {
			timeout = cfg.Timeout
		}
		n, err := notifier.NewWebhookNotifier(notifier.WebhookOptions{
			Name:    name,
			URL:     wh.URL,
			Secret:  wh.Secret,
			Headers: wh.Headers,
			Timeout: timeout,
		})
		if err != nil {
			return nil, fmt.Errorf("build webhook notifier %q: %w", name, err)
		}
		targets = append(targets, n)
	}

	if tg := cfg.Telegram; tg != nil {
		timeout := tg.Timeout
		if timeout <= 0 {
			timeout = cfg.Timeout
		}
		n, err := notifier.NewTelegramNotifier(notifier.TelegramOptions{
			Name:       tg.Name,
			BotToken:   tg.BotToken,
			ChatIDs:    tg.ChatIDs,
			APIBaseURL: tg.APIBaseURL,
			Timeout:    timeout,
		})
		if err != nil {
			return nil, fmt.Errorf("build telegram notifier: %w", err)
		}
		targets = append(targets, n)
	}

	if fs := cfg.Feishu; fs != nil {
		timeout := fs.Timeout
		if timeout <= 0 {
			timeout = cfg.Timeout
		}
		n, err := notifier.NewFeishuNotifier(notifier.FeishuOptions{
			Name:       fs.Name,
			WebhookURL: fs.WebhookURL,
			Secret:     fs.Secret,
			Clock:      clk,
			Timeout:    timeout,
		})
		if err != nil {
			return nil, fmt.Errorf("build feishu notifier: %w", err)
		}
		targets = append(targets, n)
	}

	if len(targets) == 0 {
		return nil, nil
	}

	return notifier.NewDispatcher(notifier.DispatcherOptions{
		ExternalURL: externalURL,
		Notifiers:   targets,
		Timeout:     cfg.Timeout,
		Logger:      logger,
	}), nil
}

func newLogger(levelStr string) *slog.Logger {
	var level slog.Level
	switch strings.ToLower(strings.TrimSpace(levelStr)) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
}
