package httpapi

import (
	"log/slog"
	"net/http"

	"github.com/Network-Detection-and-Response/backend/internal/config"
	"github.com/Network-Detection-and-Response/backend/internal/http/handlers"
	"github.com/Network-Detection-and-Response/backend/internal/http/middleware"
	"github.com/Network-Detection-and-Response/backend/internal/http/response"
	"github.com/Network-Detection-and-Response/backend/internal/realtime"
	authsvc "github.com/Network-Detection-and-Response/backend/internal/service/auth"
	cmdsvc "github.com/Network-Detection-and-Response/backend/internal/service/commands"
	"github.com/Network-Detection-and-Response/backend/internal/service/flows"
	"github.com/Network-Detection-and-Response/backend/internal/service/incidents"
	"github.com/Network-Detection-and-Response/backend/internal/service/isolationjobs"
	"github.com/Network-Detection-and-Response/backend/internal/service/pcapjobs"
	"github.com/Network-Detection-and-Response/backend/internal/service/stats"
	telegramsvc "github.com/Network-Detection-and-Response/backend/internal/service/telegram"
	"github.com/Network-Detection-and-Response/backend/internal/service/topology"
	"github.com/gin-gonic/gin"
)

// Dependencies wired into the HTTP layer.
type Dependencies struct {
	Config            config.Config
	Log               *slog.Logger
	DB                handlers.DBPinger
	FlowEnqueuer      handlers.FlowEnqueuer
	FlowListService   *flows.Service
	IncidentService   *incidents.Service
	TopologyService   *topology.Service
	StatsService      *stats.Service
	AuthService       *authsvc.Service
	TelegramService   *telegramsvc.Service
	CommandService    *cmdsvc.Service
	PCAPService       *pcapjobs.Service
	IsolationService  *isolationjobs.Service
	Realtime          *realtime.Hub
}

// NewRouter builds the Gin engine with health, auth, flows, incidents, topology, stats and WebSocket.
func NewRouter(deps Dependencies) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(requestLogger(deps.Log))
	r.Use(middleware.CORS(deps.Config.CORSAllowedOrigins))
	pcapUploadMax := deps.Config.PCAPMaxBytes
	if pcapUploadMax <= 0 {
		pcapUploadMax = 50 << 20
	}
	// PCAP multipart uploads need a larger body cap than JSON APIs.
	r.Use(middleware.LimitRequestBodyWithPCAP(deps.Config.MaxBodyBytes, pcapUploadMax+1<<20))
	r.MaxMultipartMemory = deps.Config.MaxBodyBytes
	if deps.PCAPService != nil && pcapUploadMax > r.MaxMultipartMemory {
		r.MaxMultipartMemory = pcapUploadMax
	}

	health := &handlers.Health{DB: deps.DB}
	r.GET("/healthz", health.Healthz)
	r.GET("/readyz", health.Readyz)

	cookieName := authCookieName(deps.Config)
	csrf := middleware.ProtectStateChange(deps.Config.CORSAllowedOrigins)

	var requireSession gin.HandlerFunc
	if deps.AuthService != nil {
		authSvc := deps.AuthService
		requireSession = middleware.RequireSession(cookieName, func(c *gin.Context, rawToken string) (authsvc.SessionUser, error) {
			return authSvc.ResolveSession(c.Request.Context(), rawToken)
		})
	}

	// WebSocket: session required before upgrade (no URL-token bypass).
	if deps.Realtime != nil {
		ws := &handlers.Stream{Hub: deps.Realtime}
		if requireSession != nil {
			r.GET("/ws/stream", requireSession, ws.Serve)
		} else {
			r.GET("/ws/stream", rejectUnauthenticated, ws.Serve)
		}
	}

	flowHandlers := &handlers.Flows{
		Enqueuer:         deps.FlowEnqueuer,
		MaxFlowsPerBatch: deps.Config.MaxFlowsPerBatch,
		ListService:      deps.FlowListService,
	}
	v1 := r.Group("/api/v1")
	{
		// Sensor ingest + command plane: API key only — never require a user session cookie.
		sensorKey := middleware.SensorAPIKey(deps.Config.SensorAPIKey)
		v1.POST("/flows", sensorKey, flowHandlers.AcceptBatch)
		if deps.CommandService != nil {
			sc := &handlers.SensorCommands{Service: deps.CommandService}
			v1.GET("/sensor/commands", sensorKey, sc.Poll)
			v1.POST("/sensor/commands/:id/ack", sensorKey, sc.Ack)
			v1.POST("/sensor/commands/:id/result", sensorKey, sc.Result)
		}
		if deps.PCAPService != nil {
			pcapH := &handlers.PCAP{Service: deps.PCAPService}
			v1.POST("/sensor/pcap/:command_id/upload", sensorKey, pcapH.Upload)
		}

		if deps.AuthService != nil {
			authHandlers := &handlers.Auth{
				Service:      deps.AuthService,
				CookieName:   cookieName,
				CookieSecure: deps.Config.AuthCookieSecure,
				SameSite:     http.SameSiteLaxMode,
			}
			registerLimiter := middleware.NewRateLimiter(
				deps.Config.AuthRateLimitRegister,
				deps.Config.AuthRateLimitWindow,
			)
			loginLimiter := middleware.NewRateLimiter(
				deps.Config.AuthRateLimitLogin,
				deps.Config.AuthRateLimitWindow,
			)

			authGroup := v1.Group("/auth")
			{
				authGroup.POST("/register",
					csrf,
					middleware.LimitByIP(registerLimiter, "register"),
					authHandlers.Register,
				)
				authGroup.POST("/login",
					csrf,
					middleware.LimitByIP(loginLimiter, "login"),
					authHandlers.Login,
				)
				authGroup.POST("/logout", csrf, authHandlers.Logout)
				authGroup.GET("/me", authHandlers.Me)
			}
		}

		// Dashboard / operator APIs: cookie session required.
		secured := v1.Group("")
		if requireSession != nil {
			secured.Use(requireSession)
		} else {
			secured.Use(rejectUnauthenticated)
		}

		if deps.FlowListService != nil {
			secured.GET("/flows", flowHandlers.List)
		}
		if deps.IncidentService != nil {
			inc := &handlers.Incidents{Service: deps.IncidentService}
			secured.GET("/incidents", inc.List)
			// /export must be registered before /:id so "export" is not parsed as a UUID.
			secured.GET("/incidents/export", inc.ExportCSV)
			secured.GET("/incidents/:id", inc.Get)
			secured.PATCH("/incidents/:id", csrf, inc.Patch)
		}
		if deps.TopologyService != nil {
			topo := &handlers.Topology{Service: deps.TopologyService}
			secured.GET("/topology", topo.Get)
		}
		if deps.StatsService != nil {
			st := &handlers.Stats{Service: deps.StatsService}
			secured.GET("/stats/overview", st.Overview)
			secured.GET("/stats/timeseries", st.Timeseries)
		}
		if deps.TelegramService != nil {
			tg := &handlers.Telegram{Service: deps.TelegramService}
			secured.POST("/telegram/link-token", csrf, tg.CreateLinkToken)
			secured.GET("/telegram/link", tg.GetLink)
			secured.DELETE("/telegram/link", csrf, tg.DeleteLink)
			secured.GET("/telegram/notification-settings", tg.GetNotificationSettings)
			secured.PUT("/telegram/notification-settings", csrf, tg.UpdateNotificationSettings)
		}
		if deps.CommandService != nil {
			cmdH := &handlers.Commands{Service: deps.CommandService}
			secured.POST("/commands", csrf, cmdH.Create)
			secured.GET("/commands/:id", cmdH.Get)
			secured.POST("/commands/:id/cancel", csrf, cmdH.Cancel)
		}
		if deps.PCAPService != nil {
			pcapH := &handlers.PCAP{Service: deps.PCAPService}
			secured.POST("/pcap/requests", csrf, pcapH.Request)
			secured.GET("/pcap/artifacts/:id", pcapH.GetArtifact)
			secured.GET("/pcap/artifacts/:id/download", pcapH.Download)
			secured.GET("/pcap/by-command/:command_id", pcapH.GetByCommand)
		}
		if deps.IsolationService != nil {
			isoH := &handlers.Isolation{Service: deps.IsolationService}
			secured.GET("/isolation/capabilities", isoH.Capabilities)
			secured.POST("/isolation/actions", csrf, isoH.Request)
			secured.GET("/isolation/actions/:id", isoH.Get)
			secured.POST("/isolation/actions/:id/cancel", csrf, isoH.Cancel)
		}
	}

	return r
}

func authCookieName(cfg config.Config) string {
	if name := cfg.AuthCookieName; name != "" {
		return name
	}
	if cfg.AuthCookieSecure {
		return "__Host-ndr_session"
	}
	return "ndr_session"
}

func rejectUnauthenticated(c *gin.Context) {
	response.WriteUnauthorized(c, "Требуется авторизация")
}

func requestLogger(log *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
		if log == nil {
			return
		}
		log.Info("http_request",
			"method", c.Request.Method,
			"path", c.Request.URL.Path,
			"status", c.Writer.Status(),
			"client_ip", c.ClientIP(),
		)
	}
}
