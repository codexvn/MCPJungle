package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	mcpclient "github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/mcpjungle/mcpjungle/internal/migrations"
	"github.com/mcpjungle/mcpjungle/internal/model"
	"github.com/mcpjungle/mcpjungle/internal/service/calllog"
	configSvc "github.com/mcpjungle/mcpjungle/internal/service/config"
	"github.com/mcpjungle/mcpjungle/internal/service/dashboard"
	mcpSvc "github.com/mcpjungle/mcpjungle/internal/service/mcp"
	mcpClientSvc "github.com/mcpjungle/mcpjungle/internal/service/mcpclient"
	"github.com/mcpjungle/mcpjungle/internal/service/toolgroup"
	userSvc "github.com/mcpjungle/mcpjungle/internal/service/user"
	"github.com/mcpjungle/mcpjungle/internal/telemetry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

func TestDynamicToolGroupAllowListBinding_EndToEnd(t *testing.T) {
	gin.SetMode(gin.TestMode)

	dbPath := filepath.Join(t.TempDir(), "group_acl.db")
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	require.NoError(t, migrations.Migrate(db))

	callLogSvc, err := calllog.NewService(calllog.Config{
		DB:         db,
		ArchiveDir: filepath.Join(t.TempDir(), "archives"),
	})
	require.NoError(t, err)
	t.Cleanup(callLogSvc.Shutdown)

	// Seed two enabled MCP servers (alpha, beta) with tools before initializing MCPService
	// so MCPService loads their in-memory tool instances on startup.
	alphaSrv, err := model.NewStdioServer("alpha", "Alpha server", "echo", nil, nil, "")
	require.NoError(t, err)
	require.NoError(t, db.Create(alphaSrv).Error)
	betaSrv, err := model.NewStdioServer("beta", "Beta server", "echo", nil, nil, "")
	require.NoError(t, err)
	require.NoError(t, db.Create(betaSrv).Error)

	require.NoError(t, db.Create(&model.Tool{
		ServerID:    alphaSrv.ID,
		Name:        "read",
		Description: "Alpha read",
		InputSchema: datatypes.JSON(`{"type":"object","properties":{}}`),
		Enabled:     true,
	}).Error)
	require.NoError(t, db.Create(&model.Tool{
		ServerID:    betaSrv.ID,
		Name:        "write",
		Description: "Beta write",
		InputSchema: datatypes.JSON(`{"type":"object","properties":{}}`),
		Enabled:     true,
	}).Error)

	mcpProxy := mcpserver.NewMCPServer("test-proxy", "0.1.0")
	sseProxy := mcpserver.NewMCPServer("test-sse-proxy", "0.1.0")
	mcpService, err := mcpSvc.NewMCPService(&mcpSvc.ServiceConfig{
		DB:                      db,
		McpProxyServer:          mcpProxy,
		SseMcpProxyServer:       sseProxy,
		Metrics:                 telemetry.NewNoopCustomMetrics(),
		McpServerInitReqTimeout: 5,
		CallLogService:          callLogSvc,
	})
	require.NoError(t, err)
	t.Cleanup(mcpService.Shutdown)

	tgSvc, err := toolgroup.NewToolGroupService(db, mcpService)
	require.NoError(t, err)

	srv, err := NewServer(&ServerOptions{
		MCPProxyServer:    mcpProxy,
		SseMcpProxyServer: sseProxy,
		MCPService:        mcpService,
		MCPClientService:  mcpClientSvc.NewMCPClientService(db),
		ConfigService:     configSvc.NewServerConfigService(db),
		UserService:       userSvc.NewUserService(db),
		ToolGroupService:  tgSvc,
		DashboardService:  dashboard.NewService(db, false),
		CallLogService:    callLogSvc,
		Metrics:           telemetry.NewNoopCustomMetrics(),
	})
	require.NoError(t, err)

	// Initialize Enterprise mode and grab admin token.
	w := httptest.NewRecorder()
	initReq := httptest.NewRequest(http.MethodPost, "/init", bytes.NewBufferString(`{"mode":"enterprise"}`))
	initReq.Header.Set("Content-Type", "application/json")
	srv.Router().ServeHTTP(w, initReq)
	require.Equal(t, http.StatusOK, w.Code)
	var initBody struct {
		AdminAccessToken string `json:"admin_access_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &initBody))

	// Create a Tool Group "dev" initially containing only alpha__read.
	require.NoError(t, srv.toolGroupService.CreateToolGroup(&model.ToolGroup{
		Name:          "dev",
		Description:   "Dev group",
		IncludedTools: datatypes.JSON(`["alpha__read"]`),
	}))

	// Create an MCP Client dynamically bound to "group:dev" and a non-existent "group:ghost".
	w = httptest.NewRecorder()
	createReq := httptest.NewRequest(
		http.MethodPost,
		"/api/dashboard/clients",
		bytes.NewBufferString(`{"name":"dev-agent","description":"Dynamic group agent","allow_list":["group:dev","group:ghost"]}`),
	)
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("Authorization", "Bearer "+initBody.AdminAccessToken)
	srv.Router().ServeHTTP(w, createReq)
	require.Equal(t, http.StatusCreated, w.Code)

	var created dashboardMcpClientWithToken
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	assert.Equal(t, []string{"group:dev", "group:ghost"}, created.AllowList)
	assert.Equal(t, []string{"alpha"}, created.ResolvedServers)
	require.NotEmpty(t, created.AccessToken)

	// Spin up an httptest server and connect with MCP Streamable HTTP discovery client.
	httpSrv := httptest.NewServer(srv.Router())
	defer httpSrv.Close()

	listDiscoveryDomains := func(token string) []string {
		t.Helper()
		c, err := mcpclient.NewStreamableHttpClient(
			httpSrv.URL+"/mcp?mode=discovery",
			transport.WithHTTPHeaders(map[string]string{
				"Authorization": "Bearer " + token,
			}),
		)
		require.NoError(t, err)
		require.NoError(t, c.Start(context.Background()))
		defer func() { _ = c.Close() }()

		_, err = c.Initialize(context.Background(), mcp.InitializeRequest{
			Params: mcp.InitializeParams{
				ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
				ClientInfo:      mcp.Implementation{Name: "test-agent", Version: "1.0.0"},
			},
		})
		require.NoError(t, err)

		req := mcp.CallToolRequest{}
		req.Params.Name = "discover_tools"
		req.Params.Arguments = map[string]any{}
		res, err := c.CallTool(context.Background(), req)
		require.NoError(t, err)
		require.False(t, res.IsError)
		require.NotEmpty(t, res.Content)

		tc, ok := res.Content[0].(mcp.TextContent)
		require.True(t, ok)
		var payload struct {
			Domains []struct {
				Name string `json:"name"`
			} `json:"domains"`
		}
		require.NoError(t, json.Unmarshal([]byte(tc.Text), &payload))
		names := make([]string, 0, len(payload.Domains))
		for _, d := range payload.Domains {
			names = append(names, d.Name)
		}
		return names
	}

	// Initially, dev-agent only sees "alpha".
	assert.Equal(t, []string{"alpha"}, listDiscoveryDomains(created.AccessToken))

	// Update Tool Group "dev" to also include beta__write (without editing the MCP client).
	_, err = srv.toolGroupService.UpdateToolGroup("dev", &model.ToolGroup{
		Name:          "dev",
		Description:   "Dev group updated",
		IncludedTools: datatypes.JSON(`["alpha__read","beta__write"]`),
	})
	require.NoError(t, err)

	// Immediately on the next request, dev-agent sees both "alpha" and "beta".
	assert.ElementsMatch(t, []string{"alpha", "beta"}, listDiscoveryDomains(created.AccessToken))

	// Dashboard clients listing reflects the live resolved_servers.
	w = httptest.NewRecorder()
	listReq := httptest.NewRequest(http.MethodGet, "/api/dashboard/clients", nil)
	listReq.Header.Set("Authorization", "Bearer "+initBody.AdminAccessToken)
	srv.Router().ServeHTTP(w, listReq)
	require.Equal(t, http.StatusOK, w.Code)
	var listResp dashboardMcpClientsResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &listResp))
	require.Len(t, listResp.Clients, 1)
	assert.Equal(t, []string{"alpha", "beta"}, listResp.Clients[0].ResolvedServers)

	// Client bound only to a missing group fails closed and sees zero servers.
	w = httptest.NewRecorder()
	ghostReq := httptest.NewRequest(
		http.MethodPost,
		"/api/dashboard/clients",
		bytes.NewBufferString(`{"name":"ghost-agent","allow_list":["group:does-not-exist"]}`),
	)
	ghostReq.Header.Set("Content-Type", "application/json")
	ghostReq.Header.Set("Authorization", "Bearer "+initBody.AdminAccessToken)
	srv.Router().ServeHTTP(w, ghostReq)
	require.Equal(t, http.StatusCreated, w.Code)
	var ghostCreated dashboardMcpClientWithToken
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &ghostCreated))
	assert.Empty(t, ghostCreated.ResolvedServers)
	assert.Empty(t, listDiscoveryDomains(ghostCreated.AccessToken))
}
