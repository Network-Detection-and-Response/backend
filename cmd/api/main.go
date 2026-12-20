package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Network-Detection-and-Response/backend/internal/agent"
	"github.com/Network-Detection-and-Response/backend/internal/config"
	"github.com/Network-Detection-and-Response/backend/internal/domain"
	httpapi "github.com/Network-Detection-and-Response/backend/internal/http"
	"github.com/Network-Detection-and-Response/backend/internal/integrations/ml"
	"github.com/Network-Detection-and-Response/backend/internal/notifications"
	"github.com/Network-Detection-and-Response/backend/internal/observability"
	"github.com/Network-Detection-and-Response/backend/internal/realtime"
	"github.com/Network-Detection-and-Response/backend/internal/repository/postgres"
	authsvc "github.com/Network-Detection-and-Response/backend/internal/service/auth"
	cmdsvc "github.com/Network-Detection-and-Response/backend/internal/service/commands"
	"github.com/Network-Detection-and-Response/backend/internal/service/devices"
	"github.com/Network-Detection-and-Response/backend/internal/service/flows"
	"github.com/Network-Detection-and-Response/backend/internal/service/incidents"
	"github.com/Network-Detection-and-Response/backend/internal/service/ingestion"
	"github.com/Network-Detection-and-Response/backend/internal/service/isolationjobs"
	legalsvc "github.com/Network-Detection-and-Response/backend/internal/service/legal"
	"github.com/Network-Detection-and-Response/backend/internal/service/orgs"
	"github.com/Network-Detection-and-Response/backend/internal/service/pcapjobs"
	"github.com/Network-Detection-and-Response/backend/internal/service/stats"
	telegramsvc "github.com/Network-Detection-and-Response/backend/internal/service/telegram"
	"github.com/Network-Detection-and-Response/backend/internal/service/telegramfanout"
	"github.com/Network-Detection-and-Response/backend/internal/service/telegramsend"
	"github.com/Network-Detection-and-Response/backend/internal/service/topology"
	tgbot "github.com/Network-Detection-and-Response/backend/internal/telegram"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slogTemp := observability.NewLogger("error")
		slogTemp.Error("config_load_failed", "error", err.Error())
		os.Exit(1)
	}

	log := observability.NewLogger(cfg.LogLevel)
	log.Info("starting",
		"http_addr", cfg.HTTPAddr,
		"queue_capacity", cfg.QueueCapacity,
		"worker_count", cfg.WorkerCount,
		"persist_max_attempts", cfg.PersistMaxAttempts,
		"persist_retry_base_delay", cfg.PersistRetryBaseDelay.String(),
		"telegram_ops_notify_enabled", cfg.TelegramEnabled(),
		"telegram_feature_enabled", cfg.TelegramFeatureEnabled,
		"telegram_bot_polling_enabled", cfg.TelegramBotPollingEnabled(),
		"telegram_fanout_enabled", cfg.TelegramFanoutEnabled,
		"telegram_send_enabled", cfg.TelegramSendEnabled,
		"telegram_bot_url_set", cfg.TelegramBotURL != "",
		"telegram_bot_username_set", cfg.TelegramBotUsername != "",
		"telegram_link_token_ttl", cfg.TelegramLinkTokenTTL.String(),
		"telegram_polling_timeout", cfg.TelegramPollingTimeout.String(),
		"telegram_fanout_poll_interval", cfg.TelegramFanoutPollInterval.String(),
		"telegram_fanout_batch_size", cfg.TelegramFanoutBatchSize,
		"telegram_send_poll_interval", cfg.TelegramSendPollInterval.String(),
		"telegram_send_batch_size", cfg.TelegramSendBatchSize,
		"llm_enabled", cfg.LLMEnabled(),
		"ml_enabled", cfg.MLConfigured(),
		"ml_service_url_set", cfg.MLServiceURL != "",
		"attack_threshold", cfg.AttackThreshold,
		"auth_cookie_secure", cfg.AuthCookieSecure,
		"session_ttl", cfg.SessionTTL.String(),
	)
	if !cfg.MLConfigured() {
		log.Warn("ml_disabled",
			"reason", "ML_SERVICE_URL empty or ML_ENABLED=false; flows persist without predictions or ML-driven incidents",
		)
	}

	ctx := context.Background()
	pool, err := postgres.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Error("db_connect_failed", "error", err.Error())
		os.Exit(1)
	}
	defer pool.Close()

	store := postgres.NewStore(pool)

	var telegramSender notifications.Sender
	if cfg.TelegramEnabled() {
		telegramSender = notifications.NewTelegramSender(
			cfg.TelegramAPIBaseURL,
			cfg.TelegramBotToken,
			cfg.TelegramChatID,
			cfg.TelegramHTTPTimeout,
		)
	}
	notifyQueue := notifications.NewQueue(
		cfg.TelegramEnabled(),
		telegramSender,
		notifications.QueueConfig{
			Capacity:  cfg.TelegramQueueCapacity,
			MaxTries:  cfg.TelegramMaxAttempts,
			BaseDelay: cfg.TelegramRetryBase,
		},
		log,
	)

	var predictor ingestion.Predictor
	if cfg.MLConfigured() {
		predictor = ml.NewClient(cfg.MLServiceURL, cfg.MLTimeout)
		log.Info("ml_client_ready", "url", cfg.MLServiceURL)
	}

	var explainer agent.Explainer = agent.TemplateExplainer{}
	if cfg.LLMEnabled() {
		if llm := agent.NewHTTPLLMClient(cfg.LLMBaseURL, cfg.LLMAPIKey, 5*time.Second); llm != nil {
			explainer = agent.OptionalLLMExplainer{Enabled: true, Inner: llm}
			log.Info("llm_explainer_enabled")
		}
	}
	decisionAgent := agent.New(agent.Config{
		AttackThreshold:       cfg.AttackThreshold,
		DDoSCriticalThreshold: cfg.DDoSCriticalThreshold,
	}, explainer)

	hub := realtime.NewHub(realtime.Config{
		AllowedOrigins: cfg.CORSAllowedOrigins,
		ClientBuffer:   cfg.WSClientBuffer,
		WriteWait:      cfg.WSWriteWait,
		PongWait:       cfg.WSPongWait,
		PingPeriod:     cfg.WSPingPeriod,
	}, log)

	ingestOpts := ingestion.Options{
		Realtime:      hub,
		Log:           log,
		HistoryWindow: cfg.AttackWindow,
		Notifier:      notifyQueue,
	}
	// Wire Decision Agent only when ML is active — no fabricated predictions without ML.
	if predictor != nil {
		ingestOpts.Predictor = predictor
		ingestOpts.DecisionStore = store
		ingestOpts.Agent = decisionAgent
	}

	ingestSvc := ingestion.NewService(store, ingestOpts)
	queue := ingestion.NewQueue(
		cfg.QueueCapacity,
		cfg.WorkerCount,
		ingestion.RetryPolicy{
			MaxAttempts: cfg.PersistMaxAttempts,
			BaseDelay:   cfg.PersistRetryBaseDelay,
		},
		ingestSvc,
		log,
	)

	incidentSvc := incidents.NewService(store)
	topologySvc := topology.NewService(store, cfg.AttackWindow, topology.Limits{
		MaxNodes:      cfg.TopologyMaxNodes,
		MaxEdges:      cfg.TopologyMaxEdges,
		DefaultWindow: cfg.TopologyDefaultWindow,
	})
	statsSvc := stats.NewService(store)
	flowListSvc := flows.NewService(store)
	legalSvc := legalsvc.NewService(store)
	legalSvc.AcceptanceRequired = cfg.LegalAcceptanceRequired
	if err := legalSvc.Sync(ctx); err != nil {
		log.Error("legal_catalog_sync_failed", "error", err.Error())
		os.Exit(1)
	}
	authSvc := authsvc.NewService(store, cfg.SessionTTL)
	authSvc.Legal = legalSvc
	authSvc.RequireLegalAcceptance = cfg.LegalAcceptanceRequired
	log.Info("legal_module_ready",
		"acceptance_required", cfg.LegalAcceptanceRequired,
		"documents_are_draft", legalsvc.DocumentsAreDraft(),
	)
	deviceSvc := devices.NewService(store, cfg.EnrollmentTokenTTL)
	orgSvc := orgs.NewService(store)
	telegramSvc := telegramsvc.NewService(store, cfg.TelegramBotUsername, cfg.TelegramLinkTokenTTL)
	telegramSvc.Consent = legalSvc

	commandSvc := cmdsvc.New(store, cmdsvc.Config{
		DefaultTTL: cfg.CommandDefaultTTL,
		MaxTTL:     cfg.CommandMaxTTL,
	})
	pcapSvc, err := pcapjobs.New(commandSvc, store, pcapjobs.Config{
		StorageDir: cfg.PCAPStorageDir,
		MaxBytes:   cfg.PCAPMaxBytes,
		Retention:  cfg.PCAPRetention,
	})
	if err != nil {
		log.Error("pcap_service_init_failed", "error", err.Error())
		os.Exit(1)
	}
	protIPs, protCIDRs, err := isolationjobs.ParseProtectedNetworks(cfg.IsolationProtectedTargets)
	if err != nil {
		log.Error("isolation_protected_targets_invalid", "error", err.Error())
		os.Exit(1)
	}
	isolationSvc := isolationjobs.New(commandSvc, store, isolationjobs.Config{
		EnforceEnabled: cfg.IsolationEnforceEnabled,
		ProtectedIPs:   protIPs,
		ProtectedCIDRs: protCIDRs,
		DefaultTTL:     cfg.IsolationDefaultTTLSec,
	})
	log.Info("command_plane_ready",
		"pcap_storage_dir", pcapSvc.StorageDir(),
		"pcap_max_bytes", pcapSvc.MaxBytes(),
		"isolation_enforce_enabled", isolationSvc.EnforceEnabled(),
	)

	var botPoller *tgbot.Poller
	var botAPI *tgbot.API
	switch {
	case cfg.TelegramFeatureEnabled && strings.TrimSpace(cfg.TelegramBotToken) == "":
		log.Warn("telegram_bot_polling_skipped",
			"reason", "TELEGRAM_ENABLED=true but TELEGRAM_BOT_TOKEN is empty",
		)
	case cfg.TelegramBotPollingEnabled():
		httpTimeout := cfg.TelegramPollingTimeout + 10*time.Second
		if httpTimeout < cfg.TelegramHTTPTimeout {
			httpTimeout = cfg.TelegramHTTPTimeout
		}
		botAPI = tgbot.NewAPI(cfg.TelegramAPIBaseURL, cfg.TelegramBotToken, httpTimeout)
		botHandler := tgbot.NewHandler(telegramSvc, botAPI, log, cfg.TelegramBotUsername)
		botPoller = tgbot.NewPoller(botAPI, botHandler, log, tgbot.PollerConfig{
			LongPollWait: cfg.TelegramPollingTimeout,
			RetryBase:    cfg.TelegramPollingRetryBase,
		})
		botPoller.Start(context.Background())
	default:
		log.Info("telegram_bot_polling_disabled",
			"reason", "TELEGRAM_ENABLED=false or unset",
		)
	}

	fanoutWorker := telegramfanout.NewWorker(store, log, telegramfanout.Config{
		Enabled:      cfg.TelegramFanoutEnabled,
		PollInterval: cfg.TelegramFanoutPollInterval,
		BatchSize:    cfg.TelegramFanoutBatchSize,
	})
	fanoutWorker.Start(context.Background())

	// Personal send reuses the bot API client when polling is on; otherwise builds one if token is set.
	var sendAPI *tgbot.API
	switch {
	case botAPI != nil:
		sendAPI = botAPI
	case cfg.TelegramSendEnabled && strings.TrimSpace(cfg.TelegramBotToken) != "":
		sendAPI = tgbot.NewAPI(cfg.TelegramAPIBaseURL, cfg.TelegramBotToken, cfg.TelegramHTTPTimeout)
	case cfg.TelegramSendEnabled:
		log.Warn("telegram_send_skipped",
			"reason", "TELEGRAM_SEND_ENABLED=true but TELEGRAM_BOT_TOKEN is empty",
		)
	}
	sendWorker := telegramsend.NewWorker(store, sendAPI, log, telegramsend.Config{
		Enabled:        cfg.TelegramSendEnabled && sendAPI != nil,
		PollInterval:   cfg.TelegramSendPollInterval,
		BatchSize:      cfg.TelegramSendBatchSize,
		StaleLockAfter: cfg.TelegramSendStaleLock,
		MaxAttempts:    cfg.TelegramSendMaxAttempts,
		RetryMaxAge:    cfg.TelegramSendRetryMaxAge,
		RetryBaseDelay: cfg.TelegramSendRetryBase,
		HTTPTimeout:    cfg.TelegramHTTPTimeout,
	})
	sendWorker.Start(context.Background())

	tenantResolver := httpapi.TenantResolverAdapter{
		ListFn: func(c *gin.Context, userID uuid.UUID) ([]domain.OrganizationMembership, []domain.Organization, error) {
			return store.ListActiveMembershipsByUserID(c.Request.Context(), userID)
		},
	}

	router := httpapi.NewRouter(httpapi.Dependencies{
		Config:            cfg,
		Log:               log,
		DB:                pool,
		FlowEnqueuer:      queue,
		FlowListService:   flowListSvc,
		IncidentService:   incidentSvc,
		TopologyService:   topologySvc,
		StatsService:      statsSvc,
		AuthService:       authSvc,
		LegalService:      legalSvc,
		TelegramService:   telegramSvc,
		CommandService:    commandSvc,
		PCAPService:       pcapSvc,
		IsolationService:  isolationSvc,
		DeviceService:     deviceSvc,
		OrgService:        orgSvc,
		TenantResolver:    tenantResolver,
		DeviceKeyResolver: store,
		Realtime:          hub,
	})

	srv := &http.Server{
		Addr:         cfg.HTTPAddr,
		Handler:      router,
		ReadTimeout:  cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout,
		IdleTimeout:  cfg.IdleTimeout,
	}

	go func() {
		log.Info("http_listen", "addr", cfg.HTTPAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http_server_failed", "error", err.Error())
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	sig := <-stop
	log.Info("shutdown_signal", "signal", sig.String())

	httpCtx, httpCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	if err := srv.Shutdown(httpCtx); err != nil {
		log.Error("http_shutdown_failed", "error", err.Error())
	}
	httpCancel()

	hub.Shutdown()

	queueCtx, queueCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	queue.Shutdown(queueCtx)
	queueCancel()

	notifyCtx, notifyCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	notifyQueue.Shutdown(notifyCtx)
	notifyCancel()

	if botPoller != nil {
		pollCtx, pollCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		botPoller.Shutdown(pollCtx)
		pollCancel()
	}

	fanoutCtx, fanoutCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	fanoutWorker.Shutdown(fanoutCtx)
	fanoutCancel()

	sendCtx, sendCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	sendWorker.Shutdown(sendCtx)
	sendCancel()

	log.Info("shutdown_complete")
}
