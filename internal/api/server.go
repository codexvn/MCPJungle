// Package api provides HTTP API functionality for the MCPJungle server.
package api

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mark3labs/mcp-go/server"
	"github.com/mcpjungle/mcpjungle/internal/dashboardui"
	"github.com/mcpjungle/mcpjungle/internal/model"
	"github.com/mcpjungle/mcpjungle/internal/service/calllog"
	"github.com/mcpjungle/mcpjungle/internal/service/config"
	"github.com/mcpjungle/mcpjungle/internal/service/dashboard"
	"github.com/mcpjungle/mcpjungle/internal/service/mcp"
	"github.com/mcpjungle/mcpjungle/internal/service/mcpclient"
	"github.com/mcpjungle/mcpjungle/internal/service/toolgroup"
	"github.com/mcpjungle/mcpjungle/internal/service/user"
	"github.com/mcpjungle/mcpjungle/internal/telemetry"
	"github.com/mcpjungle/mcpjungle/pkg/types"
	"github.com/mcpjungle/mcpjungle/pkg/version"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin"
)

const (
	V0PathPrefix    = "/v0"
	V0ApiPathPrefix = "/api" + V0PathPrefix
)

type ServerOptions struct {
	// MCPProxyServer is the MCP proxy server instance that contains tools for all MCP servers
	// using the stdio or streamable http transport.
	MCPProxyServer *server.MCPServer
	// SseMcpProxyServer is the MCP proxy server instance that contains tools for all MCP servers
	// using the SSE transport.
	// sse tools are kept separate because SSE is supported for backward compatibility reasons, and
	// we don't want it to interfere with the usual mcp proxy server.
	// Both sse & streamable http use http, and we don't want to mix them up either.
	SseMcpProxyServer *server.MCPServer

	MCPService       *mcp.MCPService
	MCPClientService *mcpclient.McpClientService
	ConfigService    *config.ServerConfigService
	UserService      *user.UserService
	ToolGroupService *toolgroup.ToolGroupService
	DashboardService *dashboard.Service
	CallLogService   *calllog.Service

	OtelProviders *telemetry.Providers
	Metrics       telemetry.CustomMetrics
}

// Server represents the MCPJungle registry server that handles MCP proxy and API requests
type Server struct {
	router *gin.Engine

	mcpProxyServer    *server.MCPServer
	sseMcpProxyServer *server.MCPServer

	// discoveryMu guards discoveryMcpHandler, discoverySseHandler, and discoverySseMessageHandler
	// so POST /init can rebuild the global discovery proxy without races.
	discoveryMu sync.RWMutex
	// discoveryMcpHandler serves the discovery-mode MCP server when a client
	// opts in with the discovery mode query parameter on the MCP endpoint.
	discoveryMcpHandler http.Handler
	// discoverySseHandler and discoverySseMessageHandler serve discovery-mode
	// sessions on the legacy SSE transport. Discovery sessions use their own
	// message endpoint so message routing never mixes with the eager SSE server.
	discoverySseHandler        http.Handler
	discoverySseMessageHandler http.Handler

	// dashboardAuthMu guards revokedDashboardSessions (explicitly logged-out cookie JTIs).
	dashboardAuthMu          sync.RWMutex
	revokedDashboardSessions map[string]time.Time
	oauthCSRFKey             []byte
	authLimiter              *authFailureLimiter

	mcpService       *mcp.MCPService
	mcpClientService *mcpclient.McpClientService

	configService    *config.ServerConfigService
	userService      *user.UserService
	toolGroupService *toolgroup.ToolGroupService
	dashboardService *dashboard.Service
	callLogService   *calllog.Service

	otelProviders *telemetry.Providers
	metrics       telemetry.CustomMetrics

	// groupMcpServers keeps track of mcp-go's server.SSEServer instances created for each tool group.
	// These instances serve the requests made to tool groups' SSE tools.
	// We need to maintain one instance for each group for sse to work correctly.
	groupSseServers sync.Map

	// dashboardOAuthMu guards dashboardOAuthResults, which is a short-lived
	// in-memory cache used by the browser-based dashboard OAuth flow.
	dashboardOAuthMu sync.Mutex
	// dashboardOAuthResults stores terminal dashboard-facing OAuth status for a
	// session ID (completed/failed/expired) so the frontend can poll for
	// progress after opening the upstream authorization URL.
	dashboardOAuthResults map[string]dashboardOAuthSessionResult
}

// dashboardOAuthSessionResult is the dashboard-facing terminal state for an
// upstream OAuth registration attempt. This is not the source of truth for the
// pending OAuth session itself; it is a lightweight cache used to coordinate
// callback completion and frontend polling.
type dashboardOAuthSessionResult struct {
	Status     string
	Error      string
	ServerName string
	ExpiresAt  time.Time
	UpdatedAt  time.Time
}

// NewServer initializes a new Gin server for MCPJungle registry and MCP proxy
func NewServer(opts *ServerOptions) (*Server, error) {
	s := &Server{
		mcpProxyServer:           opts.MCPProxyServer,
		sseMcpProxyServer:        opts.SseMcpProxyServer,
		mcpService:               opts.MCPService,
		mcpClientService:         opts.MCPClientService,
		configService:            opts.ConfigService,
		userService:              opts.UserService,
		toolGroupService:         opts.ToolGroupService,
		dashboardService:         opts.DashboardService,
		callLogService:           opts.CallLogService,
		otelProviders:            opts.OtelProviders,
		metrics:                  opts.Metrics,
		revokedDashboardSessions: make(map[string]time.Time),
		oauthCSRFKey:             generateRandomKey(32),
		authLimiter:              newAuthFailureLimiter(),
		dashboardOAuthResults:    make(map[string]dashboardOAuthSessionResult),
	}

	if s.mcpService != nil && s.mcpService.DiscoveryMcpProxyServer() != nil {
		s.bindDiscoveryHandlers(s.mcpService.DiscoveryMcpProxyServer())
	}

	// Set up the router after the server is fully initialized
	r, err := s.setupRouter()
	if err != nil {
		return nil, err
	}
	s.router = r

	return s, nil
}

func (s *Server) bindDiscoveryHandlers(ds *server.MCPServer) {
	if ds == nil {
		return
	}
	s.discoveryMu.Lock()
	defer s.discoveryMu.Unlock()
	s.discoveryMcpHandler = server.NewStreamableHTTPServer(ds)
	discoverySseServer := server.NewSSEServer(
		ds,
		server.WithMessageEndpoint("/discovery/message"),
		server.WithAppendQueryToMessageEndpoint(),
	)
	s.discoverySseHandler = discoverySseServer.SSEHandler()
	s.discoverySseMessageHandler = discoverySseServer.MessageHandler()
}

func (s *Server) refreshDiscoveryHandlers() {
	if s.mcpService == nil {
		return
	}
	ds, err := s.mcpService.RebuildGlobalDiscoveryProxy()
	if err != nil {
		return
	}
	s.bindDiscoveryHandlers(ds)
}

// IsInitialized returns true if the server is initialized
func (s *Server) IsInitialized() (bool, error) {
	c, err := s.configService.GetConfig()
	if err != nil {
		return false, fmt.Errorf("failed to get server config: %w", err)
	}
	return c.Initialized, nil
}

// GetMode returns the server mode if the server is initialized, otherwise an error
func (s *Server) GetMode() (model.ServerMode, error) {
	ok, err := s.IsInitialized()
	if err != nil {
		return "", fmt.Errorf("failed to check if server is initialized: %w", err)
	}
	if !ok {
		return "", fmt.Errorf("server is not initialized")
	}
	c, err := s.configService.GetConfig()
	if err != nil {
		return "", fmt.Errorf("failed to get server config: %w", err)
	}
	return c.Mode, nil
}

// InitDev initializes the server configuration in the Development mode.
// This method does not create an admin user because that is irrelevant in dev mode.
func (s *Server) InitDev() error {
	_, err := s.configService.Init(model.ModeDev)
	if err != nil {
		return fmt.Errorf("failed to initialize server config in dev mode: %w", err)
	}
	return nil
}

// Router returns the underlying HTTP handler for use with a custom HTTP server.
// This is useful for graceful shutdown support.
func (s *Server) Router() http.Handler {
	return s.router
}

// setupRouter sets up the Gin router with the MCP proxy server and API endpoints.
func (s *Server) setupRouter() (*gin.Engine, error) {
	gin.SetMode(gin.ReleaseMode)
	r := gin.Default()

	// if otel is enabled, setup prometheus metrics endpoint
	if s.otelProviders != nil && s.otelProviders.IsEnabled() {
		// instrument gin
		r.Use(otelgin.Middleware(s.otelProviders.ServiceName()))

		// expose prometheus metrics endpoint
		r.GET("/metrics", gin.WrapH(promhttp.Handler()))
	}

	r.GET(
		"/health",
		func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{"status": "ok"})
		},
	)

	r.GET(
		"/metadata",
		func(c *gin.Context) {
			m := &types.ServerMetadata{
				Version: version.GetVersion(),
			}
			c.JSON(http.StatusOK, m)
		},
	)

	r.POST("/init", s.registerInitServerHandler())

	requireEnterpriseMode := s.requireServerMode(model.ModeEnterprise)

	// Built-in OAuth 2.1 + PKCE Authorization Server endpoints (Enterprise mode only;
	// metadata endpoints return 404 in Development mode so dev clients connect without OAuth).
	r.GET("/.well-known/oauth-protected-resource", s.oauthProtectedResourceMetadataHandler())
	r.GET("/.well-known/oauth-protected-resource/*resourcePath", s.oauthProtectedResourceMetadataHandler())
	r.GET("/.well-known/oauth-authorization-server", s.oauthAuthorizationServerMetadataHandler())
	r.GET("/oauth/authorize", s.requireInitialized(), requireEnterpriseMode, s.oauthAuthorizeGetHandler())
	r.POST("/oauth/authorize", s.requireInitialized(), requireEnterpriseMode, s.oauthAuthorizePostHandler())
	r.POST("/oauth/token", s.requireInitialized(), requireEnterpriseMode, s.oauthTokenHandler())
	r.POST("/oauth/revoke", s.requireInitialized(), requireEnterpriseMode, s.oauthRevokeHandler())

	if s.dashboardService != nil {
		dashboardFileServer, err := dashboardui.FileServer()
		if err != nil {
			return nil, err
		}
		// Serve the dashboard SPA in both Dev and Enterprise modes (and before init-server
		// so operators see an initialization prompt instead of a raw 404).
		r.GET("/", gin.WrapH(dashboardFileServer))
		r.GET("/index.html", gin.WrapH(dashboardFileServer))
		r.GET("/assets/*filepath", gin.WrapH(dashboardFileServer))
	}

	// Set up the MCP proxy server on /mcp. Clients can opt into the discovery-mode
	// proxy with the discovery query parameter; requests without it hit the eager proxy.
	streamableHTTPServer := server.NewStreamableHTTPServer(s.mcpProxyServer)
	r.Any(
		"/mcp",
		s.requireInitialized(),
		s.checkAuthForMcpProxyAccess(),
		s.mcpProxyDispatchHandler(streamableHTTPServer),
	)

	r.Any(
		V0PathPrefix+"/groups/:name/mcp",
		s.requireInitialized(),
		s.checkAuthForMcpProxyAccess(),
		s.toolGroupMCPServerCallHandler(),
	)

	// Set up the SSE transport-based MCP proxy server for the global /sse endpoint.
	// Clients can opt into discovery mode with the discovery query parameter; their
	// sessions advertise /discovery/message as the message endpoint.
	sseServer := server.NewSSEServer(s.sseMcpProxyServer)
	r.Any(
		"/sse",
		s.requireInitialized(),
		s.checkAuthForMcpProxyAccess(),
		s.sseProxyDispatchHandler(sseServer.SSEHandler()),
	)
	r.Any(
		"/message",
		s.requireInitialized(),
		s.checkAuthForMcpProxyAccess(),
		func(c *gin.Context) {
			applyDiscoveryExplainContext(c)
			sseServer.MessageHandler().ServeHTTP(c.Writer, c.Request)
		},
	)
	if s.mcpService != nil && s.mcpService.DiscoveryMcpProxyServer() != nil {
		r.Any(
			"/discovery/message",
			s.requireInitialized(),
			s.checkAuthForMcpProxyAccess(),
			s.discoverySseMessageDispatchHandler(),
		)
	}

	r.Any(
		V0PathPrefix+"/groups/:name/sse",
		s.requireInitialized(),
		s.checkAuthForMcpProxyAccess(),
		s.toolGroupSseMCPServerCallHandler(),
	)
	r.Any(
		V0PathPrefix+"/groups/:name/message",
		s.requireInitialized(),
		s.checkAuthForMcpProxyAccess(),
		s.toolGroupSseMCPServerCallMessageHandler(),
	)

	// Setup /v0 API endpoints
	apiV0 := r.Group(
		V0ApiPathPrefix,
		s.requireInitialized(),
		s.verifyUserAuthForAPIAccess(),
	)

	// endpoints accessible by a standard user in enterprise mode or anyone in development mode
	userAPI := apiV0.Group("/")
	{
		userAPI.GET("/servers", s.listServersHandler())

		userAPI.GET("/tools", s.listToolsHandler())
		userAPI.POST("/tools/invoke", s.invokeToolHandler())
		userAPI.GET("/tool", s.getToolHandler())

		userAPI.GET("/resources", s.listResourcesHandler())
		userAPI.POST("/resources/get", s.getResourceHandler())
		userAPI.POST("/resources/read", s.readResourceHandler())

		// Prompt endpoints
		userAPI.GET("/prompts", s.listPromptsHandler())
		userAPI.GET("/prompt", s.getPromptHandler())
		userAPI.POST("/prompts/render", s.getPromptWithArgsHandler())

		userAPI.GET("/users/whoami", requireEnterpriseMode, s.whoAmIHandler())
	}

	// endpoints only accessible by an admin user in enterprise mode or anyone in development mode
	adminAPI := apiV0.Group("/", s.requireAdminUser())
	{
		adminAPI.POST("/servers", s.registerServerHandler())
		adminAPI.POST("/upstream_oauth/sessions/:id/complete", s.completeUpstreamOAuthSessionHandler())
		adminAPI.DELETE("/servers/:name", s.deregisterServerHandler())
		adminAPI.POST("/servers/:name/enable", s.enableServerHandler())
		adminAPI.POST("/servers/:name/disable", s.disableServerHandler())
		adminAPI.POST("/servers/:name/sync", s.syncServerToolsHandler())
		adminAPI.POST("/servers/sync-all", s.dashboardSyncAllServersHandler())
		adminAPI.GET("/servers/sync-status", s.dashboardSyncStatusHandler())

		// admin call logs, archives, and session inspection endpoints
		adminAPI.GET("/logs", s.dashboardLogsHandler())
		adminAPI.DELETE("/logs", s.dashboardLogsClearHandler())
		adminAPI.GET("/logs/export", s.dashboardLogsExportHandler())
		adminAPI.GET("/logs/archives", s.dashboardLogArchivesHandler())
		adminAPI.POST("/logs/archives/roll", s.dashboardRollLogArchiveHandler())
		adminAPI.GET("/logs/archives/:fileName/rows", s.dashboardArchiveRowsHandler())
		adminAPI.GET("/logs/archives/:fileName/download", s.dashboardArchiveDownloadHandler())
		adminAPI.DELETE("/logs/archives/:fileName", s.dashboardArchiveDeleteHandler())
		adminAPI.GET("/logs/:id", s.dashboardLogDetailHandler())
		adminAPI.GET("/sessions", s.dashboardSessionsHandler())
		adminAPI.DELETE("/sessions/upstream/:serverName", s.dashboardInvalidateUpstreamSessionHandler())

		// this endpoint is restricted to admins only because it can potentially expose sensitive information
		// like bearer tokens.
		adminAPI.GET("/server_configs", s.getServerConfigsHandler())

		adminAPI.POST("/tools/enable", s.enableToolsHandler())
		adminAPI.POST("/tools/disable", s.disableToolsHandler())

		adminAPI.POST("/prompts/enable", s.enablePromptsHandler())
		adminAPI.POST("/prompts/disable", s.disablePromptsHandler())

		// endpoints for managing MCP clients (enterprise mode only)
		adminAPI.GET(
			"/clients",
			requireEnterpriseMode,
			s.listMcpClientsHandler(),
		)
		adminAPI.POST(
			"/clients",
			requireEnterpriseMode,
			s.createMcpClientHandler(),
		)
		adminAPI.PUT(
			"/clients/:name",
			requireEnterpriseMode,
			s.updateMcpClientHandler(),
		)
		adminAPI.DELETE(
			"/clients/:name",
			requireEnterpriseMode,
			s.deleteMcpClientHandler(),
		)

		// endpoints for managing human users (enterprise mode only)
		adminAPI.POST(
			"/users",
			requireEnterpriseMode,
			s.createUserHandler(),
		)
		adminAPI.GET(
			"/users",
			requireEnterpriseMode,
			s.listUsersHandler(),
		)
		adminAPI.DELETE(
			"/users/:username",
			requireEnterpriseMode,
			s.deleteUserHandler(),
		)
		adminAPI.PUT(
			"/users/:username",
			requireEnterpriseMode,
			s.updateUserHandler(),
		)

		// endpoints for managing tool groups
		adminAPI.POST("/tool-groups", s.createToolGroupHandler())
		adminAPI.GET("/tool-groups/:name", s.getToolGroupHandler())
		adminAPI.GET("/tool-groups/:name/effective-tools", s.getToolGroupEffectiveToolsHandler())
		adminAPI.GET("/tool-groups", s.listToolGroupsHandler())
		adminAPI.DELETE("/tool-groups/:name", s.deleteToolGroupHandler())
		adminAPI.PUT("/tool-groups/:name", s.updateToolGroupHandler())
	}

	if s.dashboardService != nil {
		// Dashboard auth endpoints and OAuth callback (state-verified)
		r.GET("/api/dashboard/auth/status", s.dashboardAuthStatusHandler())
		r.POST("/api/dashboard/auth/login", s.requireInitialized(), s.dashboardAuthLoginHandler())
		r.POST("/api/dashboard/auth/logout", s.dashboardAuthLogoutHandler())
		r.GET("/api/dashboard/oauth/callback", s.requireInitialized(), s.dashboardOAuthCallbackHandler())

		dashboardAPI := r.Group(
			"/api/dashboard",
			s.requireInitialized(),
			s.requireDashboardAdminAuth(),
		)
		{
			dashboardAPI.GET("/overview", s.dashboardOverviewHandler())
			dashboardAPI.GET("/servers", s.dashboardServersHandler())
			dashboardAPI.POST("/servers", s.dashboardRegisterServerHandler())
			dashboardAPI.GET("/oauth/session/:id", s.dashboardOAuthSessionHandler())
			dashboardAPI.DELETE("/servers/:name", s.dashboardDeleteServerHandler())
			dashboardAPI.PATCH("/servers/:name/enabled", s.dashboardSetServerEnabledHandler())
			dashboardAPI.POST("/servers/:name/sync", s.syncServerToolsHandler())
			dashboardAPI.POST("/servers/sync-all", s.dashboardSyncAllServersHandler())
			dashboardAPI.GET("/servers/sync-status", s.dashboardSyncStatusHandler())
			dashboardAPI.GET("/tools", s.dashboardToolsHandler())
			dashboardAPI.PATCH("/tools/:name/enabled", s.dashboardSetToolEnabledHandler())
			dashboardAPI.GET("/tool-groups", s.dashboardToolGroupsHandler())
			dashboardAPI.POST("/tool-groups", s.dashboardCreateToolGroupHandler())
			dashboardAPI.GET("/tool-groups/:name", s.dashboardGetToolGroupHandler())
			dashboardAPI.PUT("/tool-groups/:name", s.dashboardUpdateToolGroupHandler())
			dashboardAPI.DELETE("/tool-groups/:name", s.dashboardDeleteToolGroupHandler())
			dashboardAPI.GET("/prompts", s.dashboardPromptsHandler())
			dashboardAPI.PATCH("/prompts/:name/enabled", s.dashboardSetPromptEnabledHandler())
			dashboardAPI.GET("/resources", s.dashboardResourcesHandler())
			dashboardAPI.GET("/diagnostics", s.dashboardDiagnosticsHandler())

			// Enterprise-mode MCP Client management
			dashboardAPI.GET("/clients", requireEnterpriseMode, s.dashboardListClientsHandler())
			dashboardAPI.POST("/clients", requireEnterpriseMode, s.dashboardCreateClientHandler())
			dashboardAPI.PUT("/clients/:name", requireEnterpriseMode, s.dashboardUpdateClientHandler())
			dashboardAPI.POST("/clients/:name/rotate-token", requireEnterpriseMode, s.dashboardRotateClientTokenHandler())
			dashboardAPI.POST("/clients/:name/oauth", requireEnterpriseMode, s.dashboardProvisionClientOAuthHandler())
			dashboardAPI.DELETE("/clients/:name/oauth", requireEnterpriseMode, s.dashboardDisableClientOAuthHandler())
			dashboardAPI.POST("/clients/:name/oauth/secrets", requireEnterpriseMode, s.dashboardCreateClientOAuthSecretHandler())
			dashboardAPI.DELETE("/clients/:name/oauth/secrets/:secretId", requireEnterpriseMode, s.dashboardDeleteClientOAuthSecretHandler())
			dashboardAPI.POST("/clients/:name/oauth/revoke-tokens", requireEnterpriseMode, s.dashboardRevokeClientOAuthTokensHandler())
			dashboardAPI.GET("/clients/:name/oauth/grants", requireEnterpriseMode, s.dashboardListClientOAuthGrantsHandler())
			dashboardAPI.DELETE("/clients/:name/oauth/grants/:familyId", requireEnterpriseMode, s.dashboardRevokeClientOAuthGrantHandler())
			dashboardAPI.DELETE("/clients/:name", requireEnterpriseMode, s.dashboardDeleteClientHandler())
			dashboardAPI.GET("/oauth/grants", requireEnterpriseMode, s.dashboardListAllOAuthGrantsHandler())

			dashboardAPI.GET("/logs", s.dashboardLogsHandler())
			dashboardAPI.DELETE("/logs", s.dashboardLogsClearHandler())
			dashboardAPI.GET("/logs/stream", s.dashboardLogsStreamHandler())
			dashboardAPI.GET("/logs/export", s.dashboardLogsExportHandler())
			dashboardAPI.GET("/logs/archives", s.dashboardLogArchivesHandler())
			dashboardAPI.POST("/logs/archives/roll", s.dashboardRollLogArchiveHandler())
			dashboardAPI.GET("/logs/archives/:fileName/rows", s.dashboardArchiveRowsHandler())
			dashboardAPI.GET("/logs/archives/:fileName/download", s.dashboardArchiveDownloadHandler())
			dashboardAPI.DELETE("/logs/archives/:fileName", s.dashboardArchiveDeleteHandler())
			dashboardAPI.GET("/logs/:id", s.dashboardLogDetailHandler())

			dashboardAPI.GET("/sessions", s.dashboardSessionsHandler())
			dashboardAPI.DELETE("/sessions/upstream/:serverName", s.dashboardInvalidateUpstreamSessionHandler())
		}
	}

	return r, nil
}
