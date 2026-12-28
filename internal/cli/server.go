package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/provider/bitwarden"
	"github.com/goatwarden/goatwarden/internal/provider/local"
	"github.com/goatwarden/goatwarden/internal/store"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
	"github.com/goatwarden/goatwarden/internal/webui"
	"github.com/google/uuid"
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

func runServer(parentCtx context.Context, cfg *config.Config) (runErr error) {
	logger := newLogger(cfg.Log.Level)

	ctx, stop := signal.NotifyContext(parentCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := entstore.OpenSQLite(ctx, cfg.Database.Path)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	clk := clock.RealClock{}
	srv, bgStarter, cleanup, err := buildServerWithLifecycle(cfg, st, clk, logger)
	if err != nil {
		return err
	}
	if cleanup != nil {
		defer func() {
			if err := cleanup(); err != nil {
				if runErr == nil {
					runErr = err
				} else {
					logger.Error("secret provider cleanup failed", "error", err)
				}
			}
		}()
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
		srv.StopWaits()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutdownCtx)
	}
}

// BuildServer constructs a Goatwarden Broker domain Service, wraps it in the
// Echo REST API Server, wires interactive IM channels/callbacks, and mounts
// the embedded HTMX Web UI.
func BuildServer(cfg *config.Config, st store.Store, clk clock.Clock, logger *slog.Logger) (*api.Server, error) {
	srv, _, cleanup, err := buildServerWithLifecycle(cfg, st, clk, logger)
	if err == nil && cleanup != nil {
		srv.SetCleanup(cleanup)
	}
	return srv, err
}

func buildServerWithLifecycle(
	cfg *config.Config,
	st store.Store,
	clk clock.Clock,
	logger *slog.Logger,
) (*api.Server, func(context.Context), func() error, error) {
	if clk == nil {
		clk = clock.RealClock{}
	}
	if cfg.Provider.Type == "local" {
		if err := config.ValidateLocalPaths(cfg.Database.Path, cfg.Provider.Local.Path); err != nil {
			return nil, nil, nil, err
		}
	}
	secretProvider, err := BuildSecretProvider(cfg.Provider, clk)
	if err != nil {
		if cfg.Provider.Type == "local" {
			result := "storage"
			if errors.Is(err, local.ErrLocked) {
				result = "locked"
			}
			if errors.Is(err, local.ErrCorrupt) {
				result = "corrupt"
			}
			_, auditErr := st.CreateAuditEvent(context.Background(), store.CreateAuditEventParams{
				ID: uuid.NewString(), EventType: "secret.unlocked", ActorType: store.AuditActorTypeSystem,
				ActorID: "broker", Metadata: map[string]any{"source": "system", "result": result}, CreatedAt: clk.Now().UTC(),
			})
			if auditErr != nil {
				return nil, nil, nil, local.ErrAuditUnavailable
			}
		}
		return nil, nil, nil, err
	}
	var cleanup func() error
	if closer, ok := secretProvider.(io.Closer); ok {
		cleanup = closer.Close
	}

	policyEngine, err := cfg.Policy.BuildEngine()
	if err != nil {
		if cleanup != nil {
			_ = cleanup()
		}
		return nil, nil, nil, err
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
		CommandReportTimeout:      cfg.Server.CommandReportTimeout,
		LeaseDefaultTTL:           cfg.Server.LeaseDefaultTTL,
		LeaseMaxTTL:               cfg.Server.LeaseMaxTTL,
		LeaseDefaultMaxUses:       cfg.Server.LeaseDefaultMaxUses,
		MaxPendingPerAgent:        cfg.Server.MaxPendingPerAgent,
		RequestRateLimitPerMinute: cfg.Server.RequestRateLimitPerMinute,
		RequestRateLimitBurst:     cfg.Server.RequestRateLimitBurst,
	})
	if err != nil {
		if cleanup != nil {
			_ = cleanup()
		}
		return nil, nil, nil, err
	}

	srv, err := api.New(svc, api.Options{Logger: logger})
	if err != nil {
		if cleanup != nil {
			_ = cleanup()
		}
		return nil, nil, nil, err
	}

	pendingNotifier, bgStarter, err := buildNotifiersAndIMChannels(cfg.Notifiers, cfg.Server.ExternalURL, svc, srv, st, clk, logger)
	if err != nil {
		if cleanup != nil {
			_ = cleanup()
		}
		return nil, nil, nil, err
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
		if cleanup != nil {
			_ = cleanup()
		}
		return nil, nil, nil, err
	}

	return srv, bgStarter, cleanup, nil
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
		channels     []imchannel.Channel
		allowedUsers = make(map[string]map[string]string)
		tgChannel    *imchannel.TelegramChannel
		fsChannel    *imchannel.FeishuAppChannel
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
		interactive := tg.Interactive || len(tg.AllowedUsers) > 0 || strings.TrimSpace(tg.ReceiveMode) != ""
		ch, err := imchannel.NewTelegramChannel(imchannel.TelegramOptions{
			BotToken:      tg.BotToken,
			ChatIDs:       tg.ChatIDs,
			APIBaseURL:    tg.APIBaseURL,
			OneWay:        !interactive,
			ReceiveMode:   tg.ReceiveMode,
			WebhookSecret: tg.WebhookSecret,
			Timeout:       timeout,
			Logger:        logger,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("build telegram channel: %w", err)
		}
		channels = append(channels, ch)
		if interactive {
			tgChannel = ch
			allowedUsers[ch.Name()] = tg.AllowedUsers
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
			ch, err := imchannel.NewFeishuWebhookChannel(imchannel.FeishuWebhookOptions{
				Name:       fs.Name,
				WebhookURL: fs.WebhookURL,
				Secret:     fs.Secret,
				Clock:      clk,
				Timeout:    timeout,
			})
			if err != nil {
				return nil, nil, fmt.Errorf("build feishu webhook channel: %w", err)
			}
			channels = append(channels, ch)
		}
	}

	if cfg.WebhookCallback != nil {
		allowedUsers["webhook"] = cfg.WebhookCallback.AllowedUsers
	}

	if len(channels) == 0 && cfg.WebhookCallback == nil {
		return nil, nil, nil
	}

	coord, err := imchannel.NewCoordinator(imchannel.CoordinatorOptions{
		Service:      svc,
		Store:        st,
		Clock:        clk,
		Logger:       logger,
		ExternalURL:  externalURL,
		Channels:     channels,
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
	case "local":
		key, err := hex.DecodeString(cfg.Local.Key)
		defer clear(key)
		if err != nil || len(key) != 32 {
			return nil, local.ErrInvalidInput
		}
		return local.Open(context.Background(), local.Options{
			Path: cfg.Local.Path, Key: key, Namespaces: cfg.ConfiguredNamespaces(), Clock: clk,
		})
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
	case "bitwarden":
		namespaces := make(map[string]bitwarden.NamespaceConfig, len(cfg.Namespaces))
		for name, ns := range cfg.Namespaces {
			namespaces[name] = bitwarden.NamespaceConfig{
				Folder:         ns.Folder,
				FolderID:       ns.FolderID,
				OrganizationID: ns.OrganizationID,
				Collection:     ns.Collection,
				CollectionID:   ns.CollectionID,
				Item:           ns.Item,
				ItemID:         ns.ItemID,
				Mode:           ns.Mode,
				Field:          ns.Field,
			}
		}
		return bitwarden.New(bitwarden.Options{
			BaseURL:        cfg.Bitwarden.BaseURL,
			IdentityURL:    cfg.Bitwarden.IdentityURL,
			APIURL:         cfg.Bitwarden.APIURL,
			AuthMode:       cfg.Bitwarden.AuthMode,
			ClientID:       cfg.Bitwarden.ClientID,
			ClientSecret:   cfg.Bitwarden.ClientSecret,
			Email:          cfg.Bitwarden.Email,
			MasterPassword: cfg.Bitwarden.MasterPassword,
			Namespaces:     namespaces,
			Clock:          clk,
			Timeout:        cfg.Bitwarden.Timeout,
		})
	default:
		return nil, fmt.Errorf("unsupported secret provider type %q", cfg.Type)
	}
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
