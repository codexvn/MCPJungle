package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/mcpjungle/mcpjungle/internal/service/mcpclient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func computeS256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func setTrustedProxyForwarded(req *http.Request, externalHost string) {
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", externalHost)
}

func extractHiddenInputValue(htmlBody, name string) string {
	re := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `"\s+value="([^"]+)"`)
	m := re.FindStringSubmatch(htmlBody)
	if len(m) == 2 {
		return m[1]
	}
	return ""
}

func TestOAuth21Server_FullAuthorizationCodePKCEFlowAndRevocation(t *testing.T) {
	srv, _ := setupEnterpriseAuthTestServer(t)

	// 0. Before Enterprise init, well-known metadata must return 404.
	w := httptest.NewRecorder()
	srv.Router().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
	require.Equal(t, http.StatusNotFound, w.Code)

	// 1. Initialize server in Enterprise mode.
	w = httptest.NewRecorder()
	initReq := httptest.NewRequest(http.MethodPost, "/init", bytes.NewBufferString(`{"mode":"enterprise"}`))
	initReq.Header.Set("Content-Type", "application/json")
	srv.Router().ServeHTTP(w, initReq)
	require.Equal(t, http.StatusOK, w.Code)
	var initBody struct {
		AdminAccessToken string `json:"admin_access_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &initBody))
	adminToken := initBody.AdminAccessToken
	require.NotEmpty(t, adminToken)

	// 2. Unauthenticated MCP request returns 401 with RFC 9728 WWW-Authenticate header honoring forwarded host+port.
	w = httptest.NewRecorder()
	unauthReq := httptest.NewRequest(http.MethodPost, "/v0/groups/development/mcp?mode=discovery", bytes.NewBufferString(`{}`))
	unauthReq.Host = "127.0.0.1:8080"
	setTrustedProxyForwarded(unauthReq, "gateway.example.com:8443")
	srv.Router().ServeHTTP(w, unauthReq)
	require.Equal(t, http.StatusUnauthorized, w.Code)
	wwwAuth := w.Header().Get("WWW-Authenticate")
	assert.Contains(t, wwwAuth, `resource_metadata="https://gateway.example.com:8443/.well-known/oauth-protected-resource/v0/groups/development/mcp"`)

	// 3. Discovery metadata endpoints reflect external https host + custom port.
	w = httptest.NewRecorder()
	prmReq := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource/v0/groups/development/mcp", nil)
	setTrustedProxyForwarded(prmReq, "gateway.example.com:8443")
	srv.Router().ServeHTTP(w, prmReq)
	require.Equal(t, http.StatusOK, w.Code)
	var prm map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &prm))
	assert.Equal(t, "https://gateway.example.com:8443/v0/groups/development/mcp", prm["resource"])
	assert.Equal(t, []any{"https://gateway.example.com:8443"}, prm["authorization_servers"])

	w = httptest.NewRecorder()
	asReq := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)
	setTrustedProxyForwarded(asReq, "gateway.example.com:8443")
	srv.Router().ServeHTTP(w, asReq)
	require.Equal(t, http.StatusOK, w.Code)
	var asMeta map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &asMeta))
	assert.Equal(t, "https://gateway.example.com:8443", asMeta["issuer"])
	assert.Equal(t, "https://gateway.example.com:8443/oauth/authorize", asMeta["authorization_endpoint"])
	assert.Equal(t, "https://gateway.example.com:8443/oauth/token", asMeta["token_endpoint"])
	assert.Equal(t, "https://gateway.example.com:8443/oauth/revoke", asMeta["revocation_endpoint"])

	// 4. Create an MCP Client and provision OAuth 2.1 credentials via Dashboard API.
	w = httptest.NewRecorder()
	createClientReq := httptest.NewRequest(
		http.MethodPost,
		"/api/dashboard/clients",
		bytes.NewBufferString(`{"name":"gemini-web","description":"Gemini Web OAuth","allow_list":["*"]}`),
	)
	createClientReq.Header.Set("Content-Type", "application/json")
	createClientReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, createClientReq)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	redirectURI := "https://gemini.google.com/oauth/callback"
	w = httptest.NewRecorder()
	provReq := httptest.NewRequest(
		http.MethodPost,
		"/api/dashboard/clients/gemini-web/oauth",
		bytes.NewBufferString(`{"redirect_uris":["`+redirectURI+`"]}`),
	)
	provReq.Header.Set("Content-Type", "application/json")
	provReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, provReq)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var provResp dashboardMcpClientOAuthResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &provResp))
	require.True(t, provResp.OAuthEnabled)
	require.NotEmpty(t, provResp.OAuthClientID)
	require.NotEmpty(t, provResp.OAuthClientSecret)

	// 5. GET /oauth/authorize renders HTML consent page & sets CSRF cookie.
	verifier := "abcdefghijklmnopqrstuvwxyz0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	challenge := computeS256Challenge(verifier)
	state := "state-xyz-123"
	authQuery := url.Values{
		"client_id":             {provResp.OAuthClientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"scope":                 {"mcp"},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}

	w = httptest.NewRecorder()
	getAuthReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery.Encode(), nil)
	setTrustedProxyForwarded(getAuthReq, "gateway.example.com:8443")
	srv.Router().ServeHTTP(w, getAuthReq)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "Authorize gemini-web")
	// Ensure CSP does not restrict form-action, which would block cross-origin 302 callbacks in Chromium.
	assert.NotContains(t, w.Header().Get("Content-Security-Policy"), "form-action")
	csrfToken := extractHiddenInputValue(w.Body.String(), "csrf_token")
	require.NotEmpty(t, csrfToken)
	var csrfCookie *http.Cookie
	for _, ck := range w.Result().Cookies() {
		if ck.Name == oauthCSRFCookieName {
			csrfCookie = ck
		}
	}
	require.NotNil(t, csrfCookie)

	// 6. POST /oauth/authorize approves using admin_token and redirects with code + state.
	postForm := url.Values{
		"csrf_token":            {csrfToken},
		"client_id":             {provResp.OAuthClientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"scope":                 {"mcp"},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"admin_token":           {adminToken},
		"decision":              {"approve"},
	}
	w = httptest.NewRecorder()
	postAuthReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(postForm.Encode()))
	postAuthReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postAuthReq.Header.Set("Origin", "https://gateway.example.com:8443")
	setTrustedProxyForwarded(postAuthReq, "gateway.example.com:8443")
	postAuthReq.AddCookie(csrfCookie)
	srv.Router().ServeHTTP(w, postAuthReq)
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())

	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "gemini.google.com", loc.Host)
	assert.Equal(t, state, loc.Query().Get("state"))
	authCode := loc.Query().Get("code")
	require.NotEmpty(t, authCode)

	// 7. POST /oauth/token rejects wrong PKCE verifier.
	badTokenForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {authCode},
		"redirect_uri":  {redirectURI},
		"code_verifier": {"wrong-verifier-that-is-at-least-43-characters-long-12345"},
		"client_id":     {provResp.OAuthClientID},
		"client_secret": {provResp.OAuthClientSecret},
	}
	w = httptest.NewRecorder()
	badTokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(badTokenForm.Encode()))
	badTokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	srv.Router().ServeHTTP(w, badTokReq)
	require.Equal(t, http.StatusBadRequest, w.Code)

	// 8. POST /oauth/token succeeds with valid PKCE verifier (via Basic auth).
	tokenForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {authCode},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	w = httptest.NewRecorder()
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth(provResp.OAuthClientID, provResp.OAuthClientSecret)
	srv.Router().ServeHTTP(w, tokReq)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	var tokResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &tokResp))
	require.NotEmpty(t, tokResp.AccessToken)
	require.NotEmpty(t, tokResp.RefreshToken)
	assert.Equal(t, "Bearer", tokResp.TokenType)

	// Replaying the consumed authorization code must fail.
	w = httptest.NewRecorder()
	replayCodeReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenForm.Encode()))
	replayCodeReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayCodeReq.SetBasicAuth(provResp.OAuthClientID, provResp.OAuthClientSecret)
	srv.Router().ServeHTTP(w, replayCodeReq)
	require.Equal(t, http.StatusBadRequest, w.Code)

	// 9. OAuth access_token authenticates MCP proxy (/mcp?mode=discovery initialize).
	initMCPBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"Gemini","version":"1.0.0"}}}`
	w = httptest.NewRecorder()
	mcpReq := httptest.NewRequest(http.MethodPost, "/mcp?mode=discovery", bytes.NewBufferString(initMCPBody))
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpReq.Header.Set("Accept", "application/json, text/event-stream")
	mcpReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	srv.Router().ServeHTTP(w, mcpReq)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "MCPJungle")

	// 10. Refresh token rotation + replay detection revokes the whole family.
	refreshForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokResp.RefreshToken},
		"client_id":     {provResp.OAuthClientID},
		"client_secret": {provResp.OAuthClientSecret},
	}
	w = httptest.NewRecorder()
	refReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(refreshForm.Encode()))
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	srv.Router().ServeHTTP(w, refReq)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var rotatedResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rotatedResp))
	require.NotEqual(t, tokResp.AccessToken, rotatedResp.AccessToken)
	assert.Equal(t, int64(mcpclient.ResolveOAuthAccessTokenTTL().Seconds()), rotatedResp.ExpiresIn)

	// Old access token remains valid during the rotation grace window to avoid 401 races on in-flight requests.
	w = httptest.NewRecorder()
	graceMCPReq := httptest.NewRequest(http.MethodPost, "/mcp?mode=discovery", bytes.NewBufferString(initMCPBody))
	graceMCPReq.Header.Set("Content-Type", "application/json")
	graceMCPReq.Header.Set("Accept", "application/json, text/event-stream")
	graceMCPReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	srv.Router().ServeHTTP(w, graceMCPReq)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	// Replaying the old refresh token fails and revokes both the rotated grace token and the new token.
	w = httptest.NewRecorder()
	replayRefReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(refreshForm.Encode()))
	replayRefReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	srv.Router().ServeHTTP(w, replayRefReq)
	require.Equal(t, http.StatusBadRequest, w.Code)

	for _, revokedTok := range []string{tokResp.AccessToken, rotatedResp.AccessToken} {
		w = httptest.NewRecorder()
		revokedMCPReq := httptest.NewRequest(http.MethodPost, "/mcp?mode=discovery", bytes.NewBufferString(initMCPBody))
		revokedMCPReq.Header.Set("Content-Type", "application/json")
		revokedMCPReq.Header.Set("Authorization", "Bearer "+revokedTok)
		srv.Router().ServeHTTP(w, revokedMCPReq)
		require.Equal(t, http.StatusUnauthorized, w.Code)
	}
}

func TestOAuth21Server_PerDeviceGrantsListingAndSingleRevocation(t *testing.T) {
	srv, _ := setupEnterpriseAuthTestServer(t)

	// 1. Initialize Enterprise mode.
	w := httptest.NewRecorder()
	initReq := httptest.NewRequest(http.MethodPost, "/init", bytes.NewBufferString(`{"mode":"enterprise"}`))
	initReq.Header.Set("Content-Type", "application/json")
	srv.Router().ServeHTTP(w, initReq)
	require.Equal(t, http.StatusOK, w.Code)
	var initBody struct {
		AdminAccessToken string `json:"admin_access_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &initBody))
	adminToken := initBody.AdminAccessToken

	// 2. Create MCP Client and enable OAuth.
	w = httptest.NewRecorder()
	createReq := httptest.NewRequest(
		http.MethodPost,
		"/api/dashboard/clients",
		bytes.NewBufferString(`{"name":"multi-device","description":"Multi-device OAuth","allow_list":["*"]}`),
	)
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, createReq)
	require.Equal(t, http.StatusCreated, w.Code)

	redirectURI := "https://oauth-redirect.googleusercontent.com/r/device-test"
	w = httptest.NewRecorder()
	provReq := httptest.NewRequest(
		http.MethodPost,
		"/api/dashboard/clients/multi-device/oauth",
		bytes.NewBufferString(`{"redirect_uris":["`+redirectURI+`"]}`),
	)
	provReq.Header.Set("Content-Type", "application/json")
	provReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, provReq)
	require.Equal(t, http.StatusOK, w.Code)
	var provResp dashboardMcpClientOAuthResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &provResp))

	issueDeviceToken := func(resource, ua string) string {
		t.Helper()
		suffix := "none"
		if len(resource) >= 4 {
			suffix = resource[len(resource)-4:]
		}
		verifier := "device_verifier_0123456789_abcdefghijklmnopqrstuvwxyz_" + suffix
		challenge := computeS256Challenge(verifier)
		q := url.Values{
			"client_id":             {provResp.OAuthClientID},
			"redirect_uri":          {redirectURI},
			"response_type":         {"code"},
			"scope":                 {"mcp"},
			"resource":              {resource},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
		}
		gw := httptest.NewRecorder()
		gReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
		setTrustedProxyForwarded(gReq, "gateway.example.com:8443")
		srv.Router().ServeHTTP(gw, gReq)
		require.Equal(t, http.StatusOK, gw.Code)
		csrfToken := extractHiddenInputValue(gw.Body.String(), "csrf_token")
		var csrfCookie *http.Cookie
		for _, ck := range gw.Result().Cookies() {
			if ck.Name == oauthCSRFCookieName {
				csrfCookie = ck
			}
		}
		require.NotNil(t, csrfCookie)

		pForm := url.Values{
			"csrf_token":            {csrfToken},
			"client_id":             {provResp.OAuthClientID},
			"redirect_uri":          {redirectURI},
			"response_type":         {"code"},
			"scope":                 {"mcp"},
			"resource":              {resource},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
			"admin_token":           {adminToken},
			"decision":              {"approve"},
		}
		pw := httptest.NewRecorder()
		pReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(pForm.Encode()))
		pReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		pReq.Header.Set("Origin", "https://gateway.example.com:8443")
		setTrustedProxyForwarded(pReq, "gateway.example.com:8443")
		pReq.AddCookie(csrfCookie)
		srv.Router().ServeHTTP(pw, pReq)
		require.Equal(t, http.StatusFound, pw.Code)
		loc, err := url.Parse(pw.Header().Get("Location"))
		require.NoError(t, err)
		code := loc.Query().Get("code")
		require.NotEmpty(t, code)

		tForm := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {redirectURI},
			"code_verifier": {verifier},
		}
		tw := httptest.NewRecorder()
		tReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tForm.Encode()))
		tReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tReq.Header.Set("User-Agent", ua)
		tReq.SetBasicAuth(provResp.OAuthClientID, provResp.OAuthClientSecret)
		srv.Router().ServeHTTP(tw, tReq)
		require.Equal(t, http.StatusOK, tw.Code, tw.Body.String())
		var tok struct {
			AccessToken string `json:"access_token"`
		}
		require.NoError(t, json.Unmarshal(tw.Body.Bytes(), &tok))
		require.NotEmpty(t, tok.AccessToken)
		return tok.AccessToken
	}

	// Issue two independent grants (Device A on /mcp, Device B without resource restriction).
	tokA := issueDeviceToken("https://gateway.example.com:8443/mcp", "Gemini-Web/1.0")
	tokB := issueDeviceToken("https://gateway.example.com:8443/v0/groups/happy/mcp", "Claude-Web/2.0")

	// Device B's token bound to /v0/groups/happy/mcp must be rejected with 403 on /mcp (RFC 8707 resource isolation).
	initMCPBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"Gemini","version":"1.0.0"}}}`
	w = httptest.NewRecorder()
	crossResReq := httptest.NewRequest(http.MethodPost, "/mcp?mode=discovery", bytes.NewBufferString(initMCPBody))
	crossResReq.Header.Set("Content-Type", "application/json")
	crossResReq.Header.Set("Authorization", "Bearer "+tokB)
	srv.Router().ServeHTTP(w, crossResReq)
	require.Equal(t, http.StatusForbidden, w.Code)

	// Issue a third unrestricted grant (Device C, empty resource) to verify unaffected device survives single-family revocation.
	tokC := issueDeviceToken("", "Claude-Desktop/2.0")

	// Use Device A token on /mcp (case-insensitive "bearer" scheme) so last_used_at is recorded.
	w = httptest.NewRecorder()
	useReq := httptest.NewRequest(http.MethodPost, "/mcp?mode=discovery", bytes.NewBufferString(initMCPBody))
	useReq.Header.Set("Content-Type", "application/json")
	useReq.Header.Set("Accept", "application/json, text/event-stream")
	useReq.Header.Set("Authorization", "bearer "+tokA)
	useReq.Header.Set("User-Agent", "Google-Agent")
	srv.Router().ServeHTTP(w, useReq)
	require.Equal(t, http.StatusOK, w.Code)

	// Global & per-client grants list should show all three families with metadata.
	w = httptest.NewRecorder()
	listReq := httptest.NewRequest(http.MethodGet, "/api/dashboard/oauth/grants", nil)
	listReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, listReq)
	require.Equal(t, http.StatusOK, w.Code)
	var grantsResp struct {
		Grants []struct {
			FamilyID   string  `json:"family_id"`
			ClientName string  `json:"client_name"`
			Resource   string  `json:"resource"`
			UserAgent  string  `json:"user_agent"`
			LastUsedAt *string `json:"last_used_at"`
		} `json:"grants"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &grantsResp))
	require.Len(t, grantsResp.Grants, 3)

	var familyA string
	for _, g := range grantsResp.Grants {
		assert.Equal(t, "multi-device", g.ClientName)
		if g.Resource == "https://gateway.example.com:8443/mcp" {
			familyA = g.FamilyID
			assert.Equal(t, "Google-Agent", g.UserAgent)
			assert.NotNil(t, g.LastUsedAt)
		}
	}
	require.NotEmpty(t, familyA)

	// Revoke ONLY Device A's family_id.
	w = httptest.NewRecorder()
	delReq := httptest.NewRequest(http.MethodDelete, "/api/dashboard/clients/multi-device/oauth/grants/"+familyA, nil)
	delReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, delReq)
	require.Equal(t, http.StatusOK, w.Code)

	// Device A token is now rejected (401), while Device C token still works (200).
	w = httptest.NewRecorder()
	reqA := httptest.NewRequest(http.MethodPost, "/mcp?mode=discovery", bytes.NewBufferString(initMCPBody))
	reqA.Header.Set("Content-Type", "application/json")
	reqA.Header.Set("Authorization", "Bearer "+tokA)
	srv.Router().ServeHTTP(w, reqA)
	require.Equal(t, http.StatusUnauthorized, w.Code)

	w = httptest.NewRecorder()
	reqC := httptest.NewRequest(http.MethodPost, "/mcp?mode=discovery", bytes.NewBufferString(initMCPBody))
	reqC.Header.Set("Content-Type", "application/json")
	reqC.Header.Set("Accept", "application/json, text/event-stream")
	reqC.Header.Set("Authorization", "Bearer "+tokC)
	srv.Router().ServeHTTP(w, reqC)
	require.Equal(t, http.StatusOK, w.Code)

	// Per-client list now has 2 active grants remaining (Device B + Device C).
	w = httptest.NewRecorder()
	cListReq := httptest.NewRequest(http.MethodGet, "/api/dashboard/clients/multi-device/oauth/grants", nil)
	cListReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, cListReq)
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &grantsResp))
	require.Len(t, grantsResp.Grants, 2)
}

func TestOAuth21Server_MultipleClientSecretsZeroDowntime(t *testing.T) {
	srv, _ := setupEnterpriseAuthTestServer(t)

	// 1. Initialize Enterprise mode.
	w := httptest.NewRecorder()
	initReq := httptest.NewRequest(http.MethodPost, "/init", bytes.NewBufferString(`{"mode":"enterprise"}`))
	initReq.Header.Set("Content-Type", "application/json")
	srv.Router().ServeHTTP(w, initReq)
	require.Equal(t, http.StatusOK, w.Code)
	var initBody struct {
		AdminAccessToken string `json:"admin_access_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &initBody))
	adminToken := initBody.AdminAccessToken

	// 2. Create MCP Client and enable OAuth (creates initial "Default" secret #1).
	w = httptest.NewRecorder()
	createReq := httptest.NewRequest(
		http.MethodPost,
		"/api/dashboard/clients",
		bytes.NewBufferString(`{"name":"multi-secret","description":"Multi-secret client","allow_list":["*"]}`),
	)
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, createReq)
	require.Equal(t, http.StatusCreated, w.Code)

	redirectURI := "https://oauth-redirect.googleusercontent.com/r/multi-secret-test"
	w = httptest.NewRecorder()
	provReq := httptest.NewRequest(
		http.MethodPost,
		"/api/dashboard/clients/multi-secret/oauth",
		bytes.NewBufferString(`{"redirect_uris":["`+redirectURI+`"]}`),
	)
	provReq.Header.Set("Content-Type", "application/json")
	provReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, provReq)
	require.Equal(t, http.StatusOK, w.Code)
	var provResp dashboardMcpClientOAuthResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &provResp))
	require.Len(t, provResp.OAuthSecrets, 1)
	secret1ID := provResp.OAuthSecrets[0].ID
	secret1Raw := provResp.OAuthClientSecret
	clientID := provResp.OAuthClientID

	// 3. Add a second OAuth client secret via POST /oauth/secrets without revoking secret #1.
	w = httptest.NewRecorder()
	addSecReq := httptest.NewRequest(
		http.MethodPost,
		"/api/dashboard/clients/multi-secret/oauth/secrets",
		bytes.NewBufferString(`{"label":"Gemini Mobile"}`),
	)
	addSecReq.Header.Set("Content-Type", "application/json")
	addSecReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, addSecReq)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var addSecResp dashboardMcpClientOAuthResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &addSecResp))
	require.Len(t, addSecResp.OAuthSecrets, 2)
	require.NotNil(t, addSecResp.Secret)
	assert.Equal(t, "Gemini Mobile", addSecResp.Secret.Label)
	secret2Raw := addSecResp.OAuthClientSecret
	require.NotEmpty(t, secret2Raw)
	require.NotEqual(t, secret1Raw, secret2Raw)

	exchangeWithSecret := func(rawSecret, suffix string) (int, string) {
		t.Helper()
		verifier := "multi_secret_verifier_0123456789_abcdefghijklmnopqrstuvwxyz_" + suffix
		challenge := computeS256Challenge(verifier)
		q := url.Values{
			"client_id":             {clientID},
			"redirect_uri":          {redirectURI},
			"response_type":         {"code"},
			"scope":                 {"mcp"},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
		}
		gw := httptest.NewRecorder()
		gReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
		setTrustedProxyForwarded(gReq, "gateway.example.com:8443")
		srv.Router().ServeHTTP(gw, gReq)
		require.Equal(t, http.StatusOK, gw.Code)
		csrfToken := extractHiddenInputValue(gw.Body.String(), "csrf_token")
		var csrfCookie *http.Cookie
		for _, ck := range gw.Result().Cookies() {
			if ck.Name == oauthCSRFCookieName {
				csrfCookie = ck
			}
		}
		require.NotNil(t, csrfCookie)

		pForm := url.Values{
			"csrf_token":            {csrfToken},
			"client_id":             {clientID},
			"redirect_uri":          {redirectURI},
			"response_type":         {"code"},
			"scope":                 {"mcp"},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
			"admin_token":           {adminToken},
			"decision":              {"approve"},
		}
		pw := httptest.NewRecorder()
		pReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(pForm.Encode()))
		pReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		pReq.Header.Set("Origin", "https://gateway.example.com:8443")
		setTrustedProxyForwarded(pReq, "gateway.example.com:8443")
		pReq.AddCookie(csrfCookie)
		srv.Router().ServeHTTP(pw, pReq)
		require.Equal(t, http.StatusFound, pw.Code)
		loc, err := url.Parse(pw.Header().Get("Location"))
		require.NoError(t, err)
		code := loc.Query().Get("code")

		tForm := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {redirectURI},
			"code_verifier": {verifier},
		}
		tw := httptest.NewRecorder()
		tReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tForm.Encode()))
		tReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tReq.SetBasicAuth(clientID, rawSecret)
		srv.Router().ServeHTTP(tw, tReq)
		var tok struct {
			AccessToken string `json:"access_token"`
		}
		_ = json.Unmarshal(tw.Body.Bytes(), &tok)
		return tw.Code, tok.AccessToken
	}

	// Both secret #1 and secret #2 work concurrently.
	code1, tok1 := exchangeWithSecret(secret1Raw, "s1")
	require.Equal(t, http.StatusOK, code1)
	require.NotEmpty(t, tok1)

	code2, tok2 := exchangeWithSecret(secret2Raw, "s2")
	require.Equal(t, http.StatusOK, code2)
	require.NotEmpty(t, tok2)

	// 4. Delete secret #1 only -> secret #1 fails with 401, secret #2 keeps working.
	w = httptest.NewRecorder()
	delSecReq := httptest.NewRequest(
		http.MethodDelete,
		"/api/dashboard/clients/multi-secret/oauth/secrets/"+strconv.FormatUint(uint64(secret1ID), 10),
		nil,
	)
	delSecReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, delSecReq)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var afterDel dashboardMcpClientSummary
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &afterDel))
	require.Len(t, afterDel.OAuthSecrets, 1)
	assert.Equal(t, "Gemini Mobile", afterDel.OAuthSecrets[0].Label)
	assert.NotNil(t, afterDel.OAuthSecrets[0].LastUsedAt)

	code1After, _ := exchangeWithSecret(secret1Raw, "s1b")
	require.Equal(t, http.StatusUnauthorized, code1After)

	code2After, _ := exchangeWithSecret(secret2Raw, "s2b")
	require.Equal(t, http.StatusOK, code2After)
}

func TestOAuth21Server_SecurityHardeningRegressions(t *testing.T) {
	srv, _ := setupEnterpriseAuthTestServer(t)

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
	adminToken := initBody.AdminAccessToken

	// Create client and enable OAuth with empty redirect_uris allow-list.
	w = httptest.NewRecorder()
	createReq := httptest.NewRequest(
		http.MethodPost,
		"/api/dashboard/clients",
		bytes.NewBufferString(`{"name":"sec-client","allow_list":["*"]}`),
	)
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, createReq)
	require.Equal(t, http.StatusCreated, w.Code)

	w = httptest.NewRecorder()
	provReq := httptest.NewRequest(http.MethodPost, "/api/dashboard/clients/sec-client/oauth", nil)
	provReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, provReq)
	require.Equal(t, http.StatusOK, w.Code)
	var provResp dashboardMcpClientOAuthResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &provResp))

	// 1. Open redirect prevention: with empty redirect_uris, invalid response_type or PKCE
	// MUST render a 400 error page locally rather than 302 redirecting to attacker-controlled redirect_uri.
	openRedirQ := url.Values{
		"client_id":     {provResp.OAuthClientID},
		"redirect_uri":  {"https://evil.example/phish"},
		"response_type": {"invalid"},
	}
	w = httptest.NewRecorder()
	srv.Router().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+openRedirQ.Encode(), nil))
	require.Equal(t, http.StatusBadRequest, w.Code)
	assert.Empty(t, w.Header().Get("Location"))

	// 2. Lock redirect_uris, then verify malformed JSON returns 400 and rotate_secret without redirect_uris preserves allow-list.
	lockedURI := "https://oauth-redirect.googleusercontent.com/r/locked"
	w = httptest.NewRecorder()
	lockReq := httptest.NewRequest(
		http.MethodPost,
		"/api/dashboard/clients/sec-client/oauth",
		bytes.NewBufferString(`{"redirect_uris":["`+lockedURI+`"]}`),
	)
	lockReq.Header.Set("Content-Type", "application/json")
	lockReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, lockReq)
	require.Equal(t, http.StatusOK, w.Code)

	w = httptest.NewRecorder()
	badJSONReq := httptest.NewRequest(
		http.MethodPost,
		"/api/dashboard/clients/sec-client/oauth",
		bytes.NewBufferString(`{"redirect_uris": "not-an-array"`),
	)
	badJSONReq.Header.Set("Content-Type", "application/json")
	badJSONReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, badJSONReq)
	require.Equal(t, http.StatusBadRequest, w.Code)

	w = httptest.NewRecorder()
	rotateOnlyReq := httptest.NewRequest(
		http.MethodPost,
		"/api/dashboard/clients/sec-client/oauth",
		bytes.NewBufferString(`{"rotate_secret":true}`),
	)
	rotateOnlyReq.Header.Set("Content-Type", "application/json")
	rotateOnlyReq.Header.Set("Authorization", "Bearer "+adminToken)
	srv.Router().ServeHTTP(w, rotateOnlyReq)
	require.Equal(t, http.StatusOK, w.Code)
	var afterRotate dashboardMcpClientOAuthResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &afterRotate))
	assert.Equal(t, []string{lockedURI}, afterRotate.OAuthRedirectURIs)

	// 3. Untrusted public RemoteAddr cannot spoof X-Forwarded-Host or X-Forwarded-Proto.
	w = httptest.NewRecorder()
	spoofReq := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)
	spoofReq.Host = "127.0.0.1:8080"
	spoofReq.RemoteAddr = "198.51.100.7:44321"
	spoofReq.Header.Set("X-Forwarded-Proto", "https")
	spoofReq.Header.Set("X-Forwarded-Host", "evil.attacker.example:9999")
	srv.Router().ServeHTTP(w, spoofReq)
	require.Equal(t, http.StatusOK, w.Code)
	var meta map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &meta))
	assert.Equal(t, "http://127.0.0.1:8080", meta["issuer"])

	// 4. Non-Bearer Authorization header on /mcp is rejected as missing Bearer token.
	w = httptest.NewRecorder()
	basicMCPReq := httptest.NewRequest(http.MethodPost, "/mcp?mode=discovery", bytes.NewBufferString(`{}`))
	basicMCPReq.Header.Set("Authorization", "Basic Zm9vOmJhcg==")
	srv.Router().ServeHTTP(w, basicMCPReq)
	require.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Contains(t, w.Body.String(), "missing MCP client access token")

	// 5. Rate-limit repeated invalid client_secret attempts on /oauth/token.
	for i := 0; i < authRateLimitMaxFailures; i++ {
		w = httptest.NewRecorder()
		f := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {"mcj_ac_fake"},
			"redirect_uri":  {lockedURI},
			"code_verifier": {"verifier_0123456789_abcdefghijklmnopqrstuvwxyz"},
			"client_id":     {provResp.OAuthClientID},
			"client_secret": {"wrong-secret"},
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "198.51.100.88:55555"
		srv.Router().ServeHTTP(w, req)
		require.Equal(t, http.StatusUnauthorized, w.Code)
	}
	w = httptest.NewRecorder()
	f := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {"mcj_ac_fake"},
		"redirect_uri":  {lockedURI},
		"code_verifier": {"verifier_0123456789_abcdefghijklmnopqrstuvwxyz"},
		"client_id":     {provResp.OAuthClientID},
		"client_secret": {"wrong-secret"},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "198.51.100.88:55555"
	srv.Router().ServeHTTP(w, req)
	require.Equal(t, http.StatusTooManyRequests, w.Code)
}
