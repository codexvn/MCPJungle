package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/mcpjungle/mcpjungle/internal/migrations"
	"github.com/mcpjungle/mcpjungle/internal/model"
	"github.com/mcpjungle/mcpjungle/internal/service/calllog"
	configSvc "github.com/mcpjungle/mcpjungle/internal/service/config"
	"github.com/mcpjungle/mcpjungle/internal/service/dashboard"
	mcpSvc "github.com/mcpjungle/mcpjungle/internal/service/mcp"
	"github.com/mcpjungle/mcpjungle/internal/service/mcpclient"
	"github.com/mcpjungle/mcpjungle/internal/service/toolgroup"
	userSvc "github.com/mcpjungle/mcpjungle/internal/service/user"
	"github.com/mcpjungle/mcpjungle/internal/telemetry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func setupEnterpriseAuthTestServer(t *testing.T) (*Server, *userSvc.UserService) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	dbPath := filepath.Join(t.TempDir(), "enterprise_auth.db")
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

	cfgSvc := configSvc.NewServerConfigService(db)
	uSvc := userSvc.NewUserService(db)
	tgSvc, err := toolgroup.NewToolGroupService(db, mcpService)
	require.NoError(t, err)

	srv, err := NewServer(&ServerOptions{
		MCPProxyServer:    mcpProxy,
		SseMcpProxyServer: sseProxy,
		MCPService:        mcpService,
		MCPClientService:  mcpclient.NewMCPClientService(db),
		ConfigService:     cfgSvc,
		UserService:       uSvc,
		ToolGroupService:  tgSvc,
		DashboardService:  dashboard.NewService(db, false),
		CallLogService:    callLogSvc,
		Metrics:           telemetry.NewNoopCustomMetrics(),
	})
	require.NoError(t, err)
	return srv, uSvc
}

func TestEnterpriseDashboardAuth_ClientsAndAdminAPIParity(t *testing.T) {
	srv, uSvc := setupEnterpriseAuthTestServer(t)

	// 1. Before init: /api/dashboard/auth/status reports initialized=false and /api/dashboard/overview is 403.
	w := httptest.NewRecorder()
	srv.Router().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/dashboard/auth/status", nil))
	require.Equal(t, http.StatusOK, w.Code)
	var statusResp dashboardAuthStatusResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &statusResp))
	assert.False(t, statusResp.Initialized)

	w = httptest.NewRecorder()
	srv.Router().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/dashboard/overview", nil))
	assert.Equal(t, http.StatusForbidden, w.Code)

	// 2. POST /init in enterprise mode creates admin token and refreshes global discovery proxy.
	w = httptest.NewRecorder()
	initReq := httptest.NewRequest(http.MethodPost, "/init", bytes.NewBufferString(`{"mode":"enterprise"}`))
	initReq.Header.Set("Content-Type", "application/json")
	srv.Router().ServeHTTP(w, initReq)
	require.Equal(t, http.StatusOK, w.Code)
	var initBody struct {
		AdminAccessToken string `json:"admin_access_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &initBody))
	require.NotEmpty(t, initBody.AdminAccessToken)

	stdUser, err := uSvc.CreateUser(&model.User{Username: "alice"})
	require.NoError(t, err)

	// 3. Unauthenticated & standard user cannot login or call dashboard APIs.
	w = httptest.NewRecorder()
	loginBad := httptest.NewRequest(http.MethodPost, "/api/dashboard/auth/login", bytes.NewBufferString(`{"token":"wrong"}`))
	loginBad.Header.Set("Content-Type", "application/json")
	srv.Router().ServeHTTP(w, loginBad)
	assert.Equal(t, http.StatusUnauthorized, w.Code)

	w = httptest.NewRecorder()
	loginStd := httptest.NewRequest(http.MethodPost, "/api/dashboard/auth/login", bytes.NewBufferString(`{"token":"`+stdUser.AccessToken+`"}`))
	loginStd.Header.Set("Content-Type", "application/json")
	srv.Router().ServeHTTP(w, loginStd)
	assert.Equal(t, http.StatusForbidden, w.Code)

	// 4. Admin login sets HttpOnly cookie and grants access to dashboard endpoints.
	w = httptest.NewRecorder()
	loginAdmin := httptest.NewRequest(http.MethodPost, "/api/dashboard/auth/login", bytes.NewBufferString(`{"token":"`+initBody.AdminAccessToken+`"}`))
	loginAdmin.Header.Set("Content-Type", "application/json")
	srv.Router().ServeHTTP(w, loginAdmin)
	require.Equal(t, http.StatusOK, w.Code)

	cookies := w.Result().Cookies()
	var sessionCookie *http.Cookie
	for _, ck := range cookies {
		if ck.Name == dashboardSessionCookieName {
			sessionCookie = ck
		}
	}
	require.NotNil(t, sessionCookie, "expected HttpOnly dashboard session cookie")
	assert.True(t, sessionCookie.HttpOnly)
	assert.NotEmpty(t, sessionCookie.Value)

	// Auth status with cookie -> authenticated=true
	w = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/dashboard/auth/status", nil)
	req.AddCookie(sessionCookie)
	srv.Router().ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &statusResp))
	assert.True(t, statusResp.Initialized)
	assert.True(t, statusResp.AuthRequired)
	assert.True(t, statusResp.Authenticated)
	require.NotNil(t, statusResp.User)
	assert.Equal(t, "admin", statusResp.User.Username)

	// Overview, logs, sessions, and sync-status accessible via session cookie.
	for _, path := range []string{
		"/api/dashboard/overview",
		"/api/dashboard/logs",
		"/api/dashboard/sessions",
		"/api/dashboard/servers/sync-status",
	} {
		w = httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(sessionCookie)
		srv.Router().ServeHTTP(w, r)
		assert.Equal(t, http.StatusOK, w.Code, path)
	}

	// 5. Dashboard Clients CRUD + in-place ACL update + token rotation.
	w = httptest.NewRecorder()
	createReq := httptest.NewRequest(
		http.MethodPost,
		"/api/dashboard/clients",
		bytes.NewBufferString(`{"name":"gemini-dev","description":"Dev agent","allow_list":["jira","wiki"]}`),
	)
	createReq.Header.Set("Content-Type", "application/json")
	createReq.AddCookie(sessionCookie)
	srv.Router().ServeHTTP(w, createReq)
	require.Equal(t, http.StatusCreated, w.Code)
	var createdClient dashboardMcpClientWithToken
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &createdClient))
	assert.Equal(t, "gemini-dev", createdClient.Name)
	assert.Equal(t, []string{"jira", "wiki"}, createdClient.AllowList)
	require.NotEmpty(t, createdClient.AccessToken)

	// List masks plaintext tokens.
	w = httptest.NewRecorder()
	listReq := httptest.NewRequest(http.MethodGet, "/api/dashboard/clients", nil)
	listReq.AddCookie(sessionCookie)
	srv.Router().ServeHTTP(w, listReq)
	require.Equal(t, http.StatusOK, w.Code)
	assert.NotContains(t, w.Body.String(), createdClient.AccessToken)
	assert.Contains(t, w.Body.String(), `"gemini-dev"`)

	// Update allow_list & description in place without recreating.
	w = httptest.NewRecorder()
	updReq := httptest.NewRequest(
		http.MethodPut,
		"/api/dashboard/clients/gemini-dev",
		bytes.NewBufferString(`{"description":"Read-only agent","allow_list":["jira"]}`),
	)
	updReq.Header.Set("Content-Type", "application/json")
	updReq.AddCookie(sessionCookie)
	srv.Router().ServeHTTP(w, updReq)
	require.Equal(t, http.StatusOK, w.Code)
	var updatedClient dashboardMcpClientSummary
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &updatedClient))
	assert.Equal(t, "Read-only agent", updatedClient.Description)
	assert.Equal(t, []string{"jira"}, updatedClient.AllowList)

	// Rotate token immediately changes access token.
	w = httptest.NewRecorder()
	rotReq := httptest.NewRequest(http.MethodPost, "/api/dashboard/clients/gemini-dev/rotate-token", nil)
	rotReq.AddCookie(sessionCookie)
	srv.Router().ServeHTTP(w, rotReq)
	require.Equal(t, http.StatusOK, w.Code)
	var rotated dashboardMcpClientWithToken
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rotated))
	assert.NotEmpty(t, rotated.AccessToken)
	assert.NotEqual(t, createdClient.AccessToken, rotated.AccessToken)

	// Delete client.
	w = httptest.NewRecorder()
	delReq := httptest.NewRequest(http.MethodDelete, "/api/dashboard/clients/gemini-dev", nil)
	delReq.AddCookie(sessionCookie)
	srv.Router().ServeHTTP(w, delReq)
	assert.Equal(t, http.StatusNoContent, w.Code)

	// 6. Admin REST API parity (/api/v0/servers/sync-all, /api/v0/logs, /api/v0/sessions).
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v0/servers/sync-all"},
		{http.MethodGet, "/api/v0/servers/sync-status"},
		{http.MethodGet, "/api/v0/logs"},
		{http.MethodGet, "/api/v0/sessions"},
	} {
		w = httptest.NewRecorder()
		srv.Router().ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		assert.Equal(t, http.StatusUnauthorized, w.Code, tc.path)

		w = httptest.NewRecorder()
		rStd := httptest.NewRequest(tc.method, tc.path, nil)
		rStd.Header.Set("Authorization", "Bearer "+stdUser.AccessToken)
		srv.Router().ServeHTTP(w, rStd)
		assert.Equal(t, http.StatusForbidden, w.Code, tc.path)

		w = httptest.NewRecorder()
		rAdm := httptest.NewRequest(tc.method, tc.path, nil)
		rAdm.Header.Set("Authorization", "Bearer "+initBody.AdminAccessToken)
		srv.Router().ServeHTTP(w, rAdm)
		assert.Equal(t, http.StatusOK, w.Code, tc.path)
	}

	// 6b. Cross-origin mutating cookie request is rejected with 403 (CSRF defense-in-depth).
	w = httptest.NewRecorder()
	csrfReq := httptest.NewRequest(http.MethodPost, "/api/dashboard/servers/sync-all", nil)
	csrfReq.Host = "127.0.0.1:10236"
	csrfReq.Header.Set("Origin", "https://evil.example.com")
	csrfReq.AddCookie(sessionCookie)
	srv.Router().ServeHTTP(w, csrfReq)
	assert.Equal(t, http.StatusForbidden, w.Code)

	// 7. Logout invalidates the session cookie immediately.
	w = httptest.NewRecorder()
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/dashboard/auth/logout", nil)
	logoutReq.AddCookie(sessionCookie)
	srv.Router().ServeHTTP(w, logoutReq)
	require.Equal(t, http.StatusOK, w.Code)

	w = httptest.NewRecorder()
	afterLogout := httptest.NewRequest(http.MethodGet, "/api/dashboard/overview", nil)
	afterLogout.AddCookie(sessionCookie)
	srv.Router().ServeHTTP(w, afterLogout)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

func TestDevModeDashboardAuthStatusAndClientsHidden(t *testing.T) {
	srv, _ := setupEnterpriseAuthTestServer(t)
	require.NoError(t, srv.InitDev())

	w := httptest.NewRecorder()
	srv.Router().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/dashboard/auth/status", nil))
	require.Equal(t, http.StatusOK, w.Code)
	var statusResp dashboardAuthStatusResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &statusResp))
	assert.True(t, statusResp.Initialized)
	assert.False(t, statusResp.AuthRequired)
	assert.True(t, statusResp.Authenticated)

	// Clients management endpoint is Enterprise-only (403 in dev mode).
	w = httptest.NewRecorder()
	srv.Router().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/dashboard/clients", nil))
	assert.Equal(t, http.StatusForbidden, w.Code)
}

func TestDashboardSessionCookie_LongTTLSlidingRenewalAndRotation(t *testing.T) {
	srv, uSvc := setupEnterpriseAuthTestServer(t)

	// Default TTL is 30 days; env var supports day shorthand (e.g. "7d").
	assert.Equal(t, defaultDashboardSessionTTL, dashboardSessionTTL())
	t.Setenv(dashboardSessionTTLEnvVar, "7d")
	assert.Equal(t, 7*24*time.Hour, dashboardSessionTTL())

	// Initialize Enterprise mode.
	w := httptest.NewRecorder()
	initReq := httptest.NewRequest(http.MethodPost, "/init", bytes.NewBufferString(`{"mode":"enterprise"}`))
	initReq.Header.Set("Content-Type", "application/json")
	srv.Router().ServeHTTP(w, initReq)
	require.Equal(t, http.StatusOK, w.Code)
	var initBody struct {
		AdminAccessToken string `json:"admin_access_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &initBody))

	// Login cookie carries configured 7-day Max-Age.
	w = httptest.NewRecorder()
	loginReq := httptest.NewRequest(http.MethodPost, "/api/dashboard/auth/login", bytes.NewBufferString(`{"token":"`+initBody.AdminAccessToken+`"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	srv.Router().ServeHTTP(w, loginReq)
	require.Equal(t, http.StatusOK, w.Code)
	var cookie *http.Cookie
	for _, ck := range w.Result().Cookies() {
		if ck.Name == dashboardSessionCookieName {
			cookie = ck
		}
	}
	require.NotNil(t, cookie)
	assert.Equal(t, int((7 * 24 * time.Hour).Seconds()), cookie.MaxAge)

	// Simulate an older valid cookie (issued 2h ago) -> sliding renewal emits a refreshed Set-Cookie.
	oldIssued := time.Now().Add(-2 * time.Hour)
	oldCookieVal := signDashboardCookie("admin", initBody.AdminAccessToken, "test-jti-slide", oldIssued, oldIssued.Add(7*24*time.Hour))
	w = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/dashboard/overview", nil)
	req.AddCookie(&http.Cookie{Name: dashboardSessionCookieName, Value: oldCookieVal})
	srv.Router().ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	var renewed *http.Cookie
	for _, ck := range w.Result().Cookies() {
		if ck.Name == dashboardSessionCookieName {
			renewed = ck
		}
	}
	require.NotNil(t, renewed, "expected sliding renewal Set-Cookie header")
	assert.NotEqual(t, oldCookieVal, renewed.Value)
	assert.Equal(t, int((7 * 24 * time.Hour).Seconds()), renewed.MaxAge)

	// Rotating Admin Access Token immediately invalidates existing signed cookies.
	_, err := uSvc.UpdateUser(&model.User{
		Username:    "admin",
		AccessToken: "rotated-admin-token-0123456789abcdef",
	})
	require.NoError(t, err)

	w = httptest.NewRecorder()
	afterRotate := httptest.NewRequest(http.MethodGet, "/api/dashboard/overview", nil)
	afterRotate.AddCookie(renewed)
	srv.Router().ServeHTTP(w, afterRotate)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
}
