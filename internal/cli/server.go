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
	"github.com/goatwarden/goatwarden/internal/imchannel"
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
	srv, bgStarter, err := buildServerWithBackground(cfg, st, clk, logger)
	if err != nil {
		return err
	}

	srv.Service().StartExpiryLoop(ctx, time.Second)
	if bgStarter != nil {
		bgStarter(ctx)
	}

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
// Echo REST API Server, wires interactive IM channels/callbacks, and mounts
// the embedded HTMX Web UI.
func BuildServer(cfg *config.Config, st store.Store, clk clock.Clock, logger *slog.Logger) (*api.Server, error) {
	srv, _, err := buildServerWithBackground(cfg, st, clk, logger)
	return srv, err
}

func buildServerWithBackground(
	cfg *config.Config,
	st store.Store,
	clk clock.Clock,
	logger *slog.Logger,
) (*api.Server, func(context.Context), error) {
	secretProvider, err := BuildSecretProvider(cfg.Provider, clk)
	if err != nil {
		return nil, nil, err
	}

	policyEngine, err := cfg.Policy.BuildEngine()
	if err != nil {
		return nil, nil, err
	}

	svc, err := broker.New(broker.Options{
		Store:                     st,
		Provider:                  secretProvider,
		Policy:                    policyEngine,
		Namespaces:                cfg.Provider.ConfiguredNamespaces(),
		Clock:                     clk,
		Logger:                    logger,
		Approvers:                 cfg.Approvers,
		RequestDefaultTTL:         cfg.Server.RequestDefaultTTL,
		RequestMaxTTL:             cfg.Server.RequestMaxTTL,
		GrantTTL:                  cfg.Server.GrantTTL,
		LeaseDefaultTTL:           cfg.Server.LeaseDefaultTTL,
		LeaseMaxTTL:               cfg.Server.LeaseMaxTTL,
		LeaseDefaultMaxUses:       cfg.Server.LeaseDefaultMaxUses,
		MaxPendingPerAgent:        cfg.Server.MaxPendingPerAgent,
		RequestRateLimitPerMinute: cfg.Server.RequestRateLimitPerMinute,
		RequestRateLimitBurst:     cfg.Server.RequestRateLimitBurst,
	})
	if err != nil {
		return nil, nil, err
	}

	srv, err := api.New(svc, api.Options{Logger: logger})
	if err != nil {
		return nil, nil, err
	}

	pendingNotifier, bgStarter, err := buildNotifiersAndIMChannels(cfg.Notifiers, cfg.Server.ExternalURL, svc, srv, st, clk, logger)
	if err != nil {
		return nil, nil, err
	}
	if pendingNotifier != nil {
		svc.SetNotifier(pendingNotifier)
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
		return nil, nil, err
	}

	return srv, bgStarter, nil
}

func buildNotifiersAndIMChannels(
	cfg config.NotifiersConfig,
	externalURL string,
	svc *broker.Service,
	srv *api.Server,
	st store.Store,
	clk clock.Clock,
	logger *slog.Logger,
) (broker.PendingNotifier, func(context.Context), error) {
	var (
		oneWayTargets []notifier.Notifier
		channels      []imchannel.Channel
		allowedUsers  = make(map[string]map[string]string)
		tgChannel     *imchannel.TelegramChannel
		fsChannel     *imchannel.FeishuAppChannel
	)

	callbackURL := ""
	if cfg.WebhookCallback != nil {
		base := strings.TrimRight(strings.TrimSpace(externalURL), "/")
		if base != "" {
			callbackURL = base + "/v1/callbacks/webhook"
		} else {
			callbackURL = "/v1/callbacks/webhook"
		}
	}

	for i, wh := range cfg.Webhooks {
		name := strings.TrimSpace(wh.Name)
		if name == "" {
			name = fmt.Sprintf("webhook-%d", i+1)
		}
		timeout := wh.Timeout
		if timeout <= 0 {
			timeout = cfg.Timeout
		}
		ch, err := imchannel.NewStandardWebhookChannel(imchannel.StandardWebhookOptions{
			Name:        name,
			URL:         wh.URL,
			Secret:      wh.Secret,
			Headers:     wh.Headers,
			Events:      wh.Events,
			CallbackURL: callbackURL,
			Clock:       clk,
			Timeout:     timeout,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("build standard webhook channel %q: %w", name, err)
		}
		channels = append(channels, ch)
	}

	if tg := cfg.Telegram; tg != nil {
		timeout := tg.Timeout
		if timeout <= 0 {
			timeout = cfg.Timeout
		}
		if tg.Interactive || len(tg.AllowedUsers) > 0 || strings.TrimSpace(tg.ReceiveMode) != "" {
			ch, err := imchannel.NewTelegramChannel(imchannel.TelegramOptions{
				BotToken:      tg.BotToken,
				ChatIDs:       tg.ChatIDs,
				APIBaseURL:    tg.APIBaseURL,
				ReceiveMode:   tg.ReceiveMode,
				WebhookSecret: tg.WebhookSecret,
				Timeout:       timeout,
				Logger:        logger,
			})
			if err != nil {
				return nil, nil, fmt.Errorf("build interactive telegram channel: %w", err)
			}
			tgChannel = ch
			channels = append(channels, ch)
			allowedUsers[ch.Name()] = tg.AllowedUsers
		} else {
			n, err := notifier.NewTelegramNotifier(notifier.TelegramOptions{
				Name:       tg.Name,
				BotToken:   tg.BotToken,
				ChatIDs:    tg.ChatIDs,
				APIBaseURL: tg.APIBaseURL,
				Timeout:    timeout,
			})
			if err != nil {
				return nil, nil, fmt.Errorf("build telegram notifier: %w", err)
			}
			oneWayTargets = append(oneWayTargets, n)
		}
	}

	if fs := cfg.Feishu; fs != nil {
		timeout := fs.Timeout
		if timeout <= 0 {
			timeout = cfg.Timeout
		}
		if strings.TrimSpace(fs.AppID) != "" {
			ch, err := imchannel.NewFeishuAppChannel(imchannel.FeishuAppOptions{
				AppID:             fs.AppID,
				AppSecret:         fs.AppSecret,
				VerificationToken: fs.VerificationToken,
				EncryptKey:        fs.EncryptKey,
				ReceiveMode:       fs.ReceiveMode,
				ChatIDs:           fs.ChatIDs,
				OpenIDs:           fs.OpenIDs,
				BaseURL:           fs.BaseURL,
				Timeout:           timeout,
				Logger:            logger,
			})
			if err != nil {
				return nil, nil, fmt.Errorf("build interactive feishu app channel: %w", err)
			}
			fsChannel = ch
			channels = append(channels, ch)
			allowedUsers[ch.Name()] = fs.AllowedUsers
		} else {
			n, err := notifier.NewFeishuNotifier(notifier.FeishuOptions{
				Name:       fs.Name,
				WebhookURL: fs.WebhookURL,
				Secret:     fs.Secret,
				Clock:      clk,
				Timeout:    timeout,
			})
			if err != nil {
				return nil, nil, fmt.Errorf("build feishu notifier: %w", err)
			}
			oneWayTargets = append(oneWayTargets, n)
		}
	}

	var fallback broker.PendingNotifier
	if len(oneWayTargets) > 0 {
		fallback = notifier.NewDispatcher(notifier.DispatcherOptions{
			ExternalURL: externalURL,
			Notifiers:   oneWayTargets,
			Timeout:     cfg.Timeout,
			Logger:      logger,
		})
	}

	if cfg.WebhookCallback != nil {
		allowedUsers["webhook"] = cfg.WebhookCallback.AllowedUsers
	}

	if len(channels) == 0 && cfg.WebhookCallback == nil {
		return fallback, nil, nil
	}

	coord, err := imchannel.NewCoordinator(imchannel.CoordinatorOptions{
		Service:      svc,
		Store:        st,
		Clock:        clk,
		Logger:       logger,
		ExternalURL:  externalURL,
		Channels:     channels,
		Fallback:     fallback,
		AllowedUsers: allowedUsers,
		LeasePresets: cfg.LeasePresets,
		Timeout:      cfg.Timeout,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("build imchannel coordinator: %w", err)
	}

	if tgChannel != nil {
		srv.RegisterCallbackRoute("telegram", tgChannel.WebhookHandler(coord.HandleAction))
	}
	if fsChannel != nil {
		srv.RegisterCallbackRoute("feishu", fsChannel.WebhookHandler(coord.HandleAction))
	}
	if cfg.WebhookCallback != nil {
		whHandler, err := coord.StandardWebhookCallbackHandler(cfg.WebhookCallback.Secret)
		if err != nil {
			return nil, nil, err
		}
		srv.RegisterCallbackRoute("webhook", whHandler)
	}

	return coord, coord.StartBackground, nil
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
