package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOAuth21Server_DynamicClientRegistration(t *testing.T) {
	srv, _ := setupEnterpriseAuthTestServer(t)

	w := httptest.NewRecorder()
	initReq := httptest.NewRequest(http.MethodPost, "/init", bytes.NewBufferString(`{"mode":"enterprise"}`))
	initReq.Header.Set("Content-Type", "application/json")
	srv.Router().ServeHTTP(w, initReq)
	require.Equal(t, http.StatusOK, w.Code)

	w = httptest.NewRecorder()
	metaReq := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)
	setTrustedProxyForwarded(metaReq, "gateway.example.com:8443")
	srv.Router().ServeHTTP(w, metaReq)
	require.Equal(t, http.StatusOK, w.Code)
	var meta map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &meta))
	assert.Equal(t, "https://gateway.example.com:8443/oauth/register", meta["registration_endpoint"])

	redirectURI := "https://oauth-redirect.googleusercontent.com/r/test-app-test-domain"
	w = httptest.NewRecorder()
	registerReq := httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewBufferString(
		`{"client_name":"Gemini","redirect_uris":["`+redirectURI+`"],"token_endpoint_auth_method":"client_secret_basic","grant_types":["authorization_code","refresh_token"],"response_types":["code"],"scope":"mcp"}`,
	))
	registerReq.Header.Set("Content-Type", "application/json")
	srv.Router().ServeHTTP(w, registerReq)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	var reg struct {
		ClientID              string   `json:"client_id"`
		ClientSecret          string   `json:"client_secret"`
		RedirectURIs          []string `json:"redirect_uris"`
		TokenEndpointAuthMode string   `json:"token_endpoint_auth_method"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &reg))
	require.NotEmpty(t, reg.ClientID)
	require.NotEmpty(t, reg.ClientSecret)
	assert.Equal(t, []string{redirectURI}, reg.RedirectURIs)
	assert.Equal(t, "client_secret_basic", reg.TokenEndpointAuthMode)

	verifier := "abcdefghijklmnopqrstuvwxyz0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	authQuery := url.Values{
		"client_id":             {reg.ClientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"scope":                 {"mcp"},
		"state":                 {"state-dcr"},
		"code_challenge":        {computeS256Challenge(verifier)},
		"code_challenge_method": {"S256"},
		"resource":              {"https://agent-bridge-mcp.example.com/mcp"},
	}
	w = httptest.NewRecorder()
	authReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery.Encode(), nil)
	setTrustedProxyForwarded(authReq, "gateway.example.com:8443")
	srv.Router().ServeHTTP(w, authReq)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "Gemini")
}
