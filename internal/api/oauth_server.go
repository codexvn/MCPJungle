package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mcpjungle/mcpjungle/internal/model"
	"github.com/mcpjungle/mcpjungle/internal/service/mcpclient"
	"github.com/mcpjungle/mcpjungle/pkg/types"
)

const (
	oauthCSRFCookieName = "mcpjungle_oauth_csrf"
	oauthCSRFTTL        = 10 * time.Minute
)

func (s *Server) isEnterpriseInitialized() bool {
	if s.configService == nil {
		return false
	}
	cfg, err := s.configService.GetConfig()
	return err == nil && cfg.Initialized && model.IsEnterpriseMode(cfg.Mode)
}

// oauthProtectedResourceMetadataHandler serves RFC 9728 OAuth Protected Resource Metadata
// at /.well-known/oauth-protected-resource and /.well-known/oauth-protected-resource/*resourcePath.
func (s *Server) oauthProtectedResourceMetadataHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !s.isEnterpriseInitialized() {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		base := externalBaseURL(c)
		resourcePath := c.Param("resourcePath")
		if resourcePath == "" || resourcePath == "/" {
			resourcePath = "/mcp"
		}
		c.Header("Cache-Control", "no-store")
		c.Header("Access-Control-Allow-Origin", "*")
		c.JSON(http.StatusOK, gin.H{
			"resource":                 base + resourcePath,
			"authorization_servers":    []string{base},
			"bearer_methods_supported": []string{"header"},
			"scopes_supported":         []string{"mcp"},
		})
	}
}

// oauthAuthorizationServerMetadataHandler serves RFC 8414 OAuth 2.1 Authorization Server Metadata.
func (s *Server) oauthAuthorizationServerMetadataHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !s.isEnterpriseInitialized() {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		base := externalBaseURL(c)
		c.Header("Cache-Control", "no-store")
		c.Header("Access-Control-Allow-Origin", "*")
		c.JSON(http.StatusOK, gin.H{
			"issuer":                                base,
			"authorization_endpoint":                base + "/oauth/authorize",
			"token_endpoint":                        base + "/oauth/token",
			"registration_endpoint":                 base + "/oauth/register",
			"revocation_endpoint":                   base + "/oauth/revoke",
			"response_types_supported":              []string{"code"},
			"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
			"code_challenge_methods_supported":      []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
			"scopes_supported":                      []string{"mcp"},
		})
	}
}

type oauthAuthorizeParams struct {
	ClientID            string
	RedirectURI         string
	ResponseType        string
	Scope               string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Resource            string
}

func (s *Server) signOAuthCSRF(nonce string, p oauthAuthorizeParams, expiresAt time.Time) string {
	expStr := strconv.FormatInt(expiresAt.Unix(), 10)
	payload := strings.Join([]string{
		nonce,
		p.ClientID,
		p.RedirectURI,
		p.ResponseType,
		p.Scope,
		p.State,
		p.CodeChallenge,
		p.CodeChallengeMethod,
		p.Resource,
		expStr,
	}, "\n")
	mac := hmac.New(sha256.New, s.oauthCSRFKey)
	_, _ = mac.Write([]byte(payload))
	return expStr + "." + hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) verifyOAuthCSRF(nonce, token string, p oauthAuthorizeParams) bool {
	if nonce == "" || token == "" {
		return false
	}
	expStr, _, ok := strings.Cut(token, ".")
	if !ok {
		return false
	}
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > expUnix {
		return false
	}
	expected := s.signOAuthCSRF(nonce, p, time.Unix(expUnix, 0))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(token)) == 1
}

func redirectWithOAuthParams(c *gin.Context, redirectURI string, extra map[string]string) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		renderOAuthErrorPage(c, http.StatusBadRequest, "Invalid redirect_uri", "Unable to construct redirect target.")
		return
	}
	q := u.Query()
	for k, v := range extra {
		if v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	c.Redirect(http.StatusFound, u.String())
}

func (s *Server) renderOAuthConsentPage(
	c *gin.Context,
	client *model.McpClient,
	p oauthAuthorizeParams,
	adminUser *model.User,
	errMsg string,
) {
	nonce := hex.EncodeToString(generateRandomKey(16))
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(
		oauthCSRFCookieName,
		nonce,
		int(oauthCSRFTTL.Seconds()),
		"/oauth/authorize",
		"",
		isSecureRequest(c),
		true,
	)

	csrfToken := s.signOAuthCSRF(nonce, p, time.Now().Add(oauthCSRFTTL))
	summary := s.toDashboardClientSummary(client)

	redirectHost := p.RedirectURI
	if parsed, err := url.Parse(p.RedirectURI); err == nil && parsed.Host != "" {
		redirectHost = parsed.Host
	}
	scope := strings.TrimSpace(p.Scope)
	if scope == "" {
		scope = "mcp"
	}

	data := oauthConsentPageData{
		ClientName:      client.Name,
		ClientDesc:      client.Description,
		AllowEntries:    summary.AllowList,
		ResolvedServers: summary.ResolvedServers,
		RedirectHost:    redirectHost,
		RedirectURI:     p.RedirectURI,
		Scope:           scope,
		IsAdminSignedIn: adminUser != nil,
		ErrorMessage:    errMsg,
		CSRFToken:       csrfToken,
		Params:          p,
	}
	if adminUser != nil {
		data.AdminUsername = adminUser.Username
	}

	setOAuthHTMLHeaders(c)
	c.Status(http.StatusOK)
	_ = oauthConsentTmpl.Execute(c.Writer, data)
}

func readOAuthAuthorizeParams(c *gin.Context) oauthAuthorizeParams {
	get := c.Query
	if c.Request.Method == http.MethodPost {
		get = c.PostForm
	}
	return oauthAuthorizeParams{
		ClientID:            strings.TrimSpace(get("client_id")),
		RedirectURI:         strings.TrimSpace(get("redirect_uri")),
		ResponseType:        strings.TrimSpace(get("response_type")),
		Scope:               strings.TrimSpace(get("scope")),
		State:               get("state"),
		CodeChallenge:       strings.TrimSpace(get("code_challenge")),
		CodeChallengeMethod: strings.TrimSpace(get("code_challenge_method")),
		Resource:            strings.TrimSpace(get("resource")),
	}
}

func (s *Server) validateOAuthAuthorizeRequest(
	c *gin.Context, p oauthAuthorizeParams,
) (*model.McpClient, bool) {
	client, err := s.mcpClientService.GetClientByOAuthClientID(p.ClientID)
	if err != nil {
		renderOAuthErrorPage(c, http.StatusBadRequest, "Unknown OAuth Client", "The provided client_id is not registered or OAuth is disabled for this client.")
		return nil, false
	}
	if err := mcpclient.ValidateOAuthRedirectURI(client, p.RedirectURI); err != nil {
		renderOAuthErrorPage(c, http.StatusBadRequest, "Invalid Redirect URI", err.Error())
		return nil, false
	}
	// Only bounce validation errors back to redirect_uri when the client has an explicit
	// allow-listed redirect URI; otherwise render the error locally to prevent open redirects.
	hasExplicitAllowList := len(client.GetOAuthRedirectURIs()) > 0
	if p.ResponseType != "code" {
		if hasExplicitAllowList {
			redirectWithOAuthParams(c, p.RedirectURI, map[string]string{
				"error":             "unsupported_response_type",
				"error_description": "only response_type=code is supported",
				"state":             p.State,
			})
		} else {
			renderOAuthErrorPage(c, http.StatusBadRequest, "Unsupported Response Type", "Only response_type=code is supported.")
		}
		return nil, false
	}
	if p.CodeChallenge == "" || p.CodeChallengeMethod != "S256" {
		if hasExplicitAllowList {
			redirectWithOAuthParams(c, p.RedirectURI, map[string]string{
				"error":             "invalid_request",
				"error_description": "PKCE with code_challenge_method=S256 is required",
				"state":             p.State,
			})
		} else {
			renderOAuthErrorPage(c, http.StatusBadRequest, "Invalid PKCE Parameters", "PKCE with code_challenge_method=S256 is required.")
		}
		return nil, false
	}
	return client, true
}

func (s *Server) currentAdminFromCookie(c *gin.Context) *model.User {
	rawCookie, err := c.Cookie(dashboardSessionCookieName)
	if err != nil || rawCookie == "" {
		return nil
	}
	u, renewed, ok := s.resolveDashboardAdminFromSession(rawCookie)
	if !ok {
		return nil
	}
	if renewed != "" {
		setDashboardSessionCookie(c, renewed, dashboardSessionTTL())
	}
	return u
}

func clearOAuthCSRFCookie(c *gin.Context) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(oauthCSRFCookieName, "", -1, "/oauth/authorize", "", isSecureRequest(c), true)
}

func (s *Server) oauthAuthorizeGetHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		p := readOAuthAuthorizeParams(c)
		client, ok := s.validateOAuthAuthorizeRequest(c, p)
		if !ok {
			return
		}
		s.renderOAuthConsentPage(c, client, p, s.currentAdminFromCookie(c), "")
	}
}

func (s *Server) authenticateConsentAdmin(c *gin.Context) (*model.User, string) {
	if u := s.currentAdminFromCookie(c); u != nil {
		return u, ""
	}
	ip := c.ClientIP()
	if !s.authLimiter.allow(ip) {
		return nil, "Too many failed admin login attempts. Please wait a few minutes and try again."
	}
	adminToken := strings.TrimSpace(c.PostForm("admin_token"))
	if adminToken == "" {
		return nil, "Admin Access Token is required to approve authorization."
	}
	u, err := s.userService.GetUserByAccessToken(adminToken)
	if err != nil || u.Role != types.UserRoleAdmin {
		s.authLimiter.recordFailure(ip)
		return nil, "Invalid Admin Access Token."
	}
	s.authLimiter.reset(ip)

	ttl := dashboardSessionTTL()
	if cookieVal, err := s.createDashboardSessionCookieValue(u, ttl); err == nil {
		setDashboardSessionCookie(c, cookieVal, ttl)
	}
	return u, ""
}

func (s *Server) oauthAuthorizePostHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		p := readOAuthAuthorizeParams(c)
		client, ok := s.validateOAuthAuthorizeRequest(c, p)
		if !ok {
			return
		}
		if !isSameOriginRequest(c) {
			renderOAuthErrorPage(c, http.StatusForbidden, "Cross-Origin Request Blocked", "Authorization form submission must be same-origin.")
			return
		}

		nonce, _ := c.Cookie(oauthCSRFCookieName)
		if !s.verifyOAuthCSRF(nonce, strings.TrimSpace(c.PostForm("csrf_token")), p) {
			s.renderOAuthConsentPage(c, client, p, s.currentAdminFromCookie(c), "Authorization form expired or invalid. Please review and try again.")
			return
		}

		if strings.TrimSpace(c.PostForm("decision")) != "approve" {
			clearOAuthCSRFCookie(c)
			redirectWithOAuthParams(c, p.RedirectURI, map[string]string{
				"error":             "access_denied",
				"error_description": "The administrator denied the authorization request",
				"state":             p.State,
			})
			return
		}

		adminUser, authErr := s.authenticateConsentAdmin(c)
		if authErr != "" {
			s.renderOAuthConsentPage(c, client, p, nil, authErr)
			return
		}

		code, err := s.mcpClientService.CreateOAuthAuthorizationCode(mcpclient.CreateOAuthCodeInput{
			Client:              client,
			RedirectURI:         p.RedirectURI,
			Scope:               p.Scope,
			Resource:            p.Resource,
			CodeChallenge:       p.CodeChallenge,
			CodeChallengeMethod: p.CodeChallengeMethod,
		})
		if err != nil {
			s.renderOAuthConsentPage(c, client, p, adminUser, "Failed to issue authorization code: "+err.Error())
			return
		}

		clearOAuthCSRFCookie(c)
		redirectWithOAuthParams(c, p.RedirectURI, map[string]string{
			"code":  code,
			"state": p.State,
		})
	}
}

func extractOAuthClientCredentials(c *gin.Context, form map[string]string) (string, string, bool) {
	if rawB64, ok := extractAuthSchemeToken(c.GetHeader("Authorization"), "Basic"); ok {
		if decoded, err := base64.StdEncoding.DecodeString(rawB64); err == nil {
			if id, secret, hasSep := strings.Cut(string(decoded), ":"); hasSep {
				if unescapedID, err := url.QueryUnescape(id); err == nil {
					id = unescapedID
				}
				if unescapedSecret, err := url.QueryUnescape(secret); err == nil {
					secret = unescapedSecret
				}
				return strings.TrimSpace(id), secret, true
			}
		}
	}
	return strings.TrimSpace(form["client_id"]), form["client_secret"], false
}

func parseOAuthFormOrJSON(c *gin.Context) map[string]string {
	out := make(map[string]string)
	if strings.Contains(strings.ToLower(c.GetHeader("Content-Type")), "application/json") {
		var raw map[string]any
		if err := json.NewDecoder(c.Request.Body).Decode(&raw); err == nil {
			for k, v := range raw {
				if s, ok := v.(string); ok {
					out[k] = s
				}
			}
		}
		return out
	}
	_ = c.Request.ParseForm()
	for k, vals := range c.Request.PostForm {
		if len(vals) > 0 {
			out[k] = vals[0]
		}
	}
	return out
}

func writeOAuthJSONError(c *gin.Context, err error, usedBasicAuth bool) {
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
	var oe *mcpclient.OAuthError
	if errors.As(err, &oe) {
		if oe.StatusCode == http.StatusUnauthorized && usedBasicAuth {
			c.Header("WWW-Authenticate", `Basic realm="mcpjungle"`)
		}
		c.JSON(oe.StatusCode, gin.H{
			"error":             oe.Code,
			"error_description": oe.Description,
		})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{
		"error":             "server_error",
		"error_description": "internal authorization server error",
	})
}

func (s *Server) recordOAuthEndpointOutcome(ip string, err error) {
	if err == nil {
		s.authLimiter.reset(ip)
		return
	}
	var oe *mcpclient.OAuthError
	if errors.As(err, &oe) && oe.StatusCode == http.StatusUnauthorized {
		s.authLimiter.recordFailure(ip)
	}
}

func (s *Server) oauthTokenHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Header("Pragma", "no-cache")

		ip := c.ClientIP()
		if !s.authLimiter.allow(ip) {
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error":             "invalid_request",
				"error_description": "too many failed authentication attempts, please retry later",
			})
			return
		}

		form := parseOAuthFormOrJSON(c)
		clientID, clientSecret, usedBasic := extractOAuthClientCredentials(c, form)

		var (
			pair *mcpclient.IssuedOAuthTokenPair
			err  error
		)
		switch strings.TrimSpace(form["grant_type"]) {
		case "authorization_code":
			pair, err = s.mcpClientService.ExchangeOAuthAuthorizationCode(mcpclient.ExchangeOAuthCodeInput{
				ClientID:     clientID,
				ClientSecret: clientSecret,
				Code:         strings.TrimSpace(form["code"]),
				RedirectURI:  strings.TrimSpace(form["redirect_uri"]),
				CodeVerifier: strings.TrimSpace(form["code_verifier"]),
				Resource:     strings.TrimSpace(form["resource"]),
				ClientIP:     ip,
				UserAgent:    c.GetHeader("User-Agent"),
			})
		case "refresh_token":
			pair, err = s.mcpClientService.RefreshOAuthToken(mcpclient.RefreshOAuthTokenInput{
				ClientID:     clientID,
				ClientSecret: clientSecret,
				RefreshToken: strings.TrimSpace(form["refresh_token"]),
				Resource:     strings.TrimSpace(form["resource"]),
				ClientIP:     ip,
				UserAgent:    c.GetHeader("User-Agent"),
			})
		default:
			c.JSON(http.StatusBadRequest, gin.H{
				"error":             "unsupported_grant_type",
				"error_description": "supported grant types are authorization_code and refresh_token",
			})
			return
		}

		s.recordOAuthEndpointOutcome(ip, err)
		if err != nil {
			writeOAuthJSONError(c, err, usedBasic)
			return
		}

		c.JSON(http.StatusOK, gin.H{
			"access_token":  pair.AccessToken,
			"token_type":    pair.TokenType,
			"expires_in":    pair.ExpiresIn,
			"refresh_token": pair.RefreshToken,
			"scope":         pair.Scope,
		})
	}
}

func (s *Server) oauthRevokeHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Header("Pragma", "no-cache")

		ip := c.ClientIP()
		if !s.authLimiter.allow(ip) {
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error":             "invalid_request",
				"error_description": "too many failed authentication attempts, please retry later",
			})
			return
		}

		form := parseOAuthFormOrJSON(c)
		clientID, clientSecret, usedBasic := extractOAuthClientCredentials(c, form)
		err := s.mcpClientService.RevokeOAuthToken(clientID, clientSecret, strings.TrimSpace(form["token"]))
		s.recordOAuthEndpointOutcome(ip, err)
		if err != nil {
			writeOAuthJSONError(c, err, usedBasic)
			return
		}
		c.JSON(http.StatusOK, gin.H{"revoked": true})
	}
}

type oauthRegisterRequest struct {
	ClientName              string   `json:"client_name"`
	Description             string   `json:"client_description"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scope                   string   `json:"scope"`
}

func writeOAuthRegisterError(c *gin.Context, code, description string) {
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusBadRequest, gin.H{
		"error":             code,
		"error_description": description,
	})
}

func newDCRClientName() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "dcr_" + hex.EncodeToString(buf), nil
}

// oauthRegisterHandler implements RFC 7591 Dynamic Client Registration for the built-in
// OAuth 2.1 authorization server. Registered clients still require administrator consent
// before any authorization code can be issued.
func (s *Server) oauthRegisterHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		req := oauthRegisterRequest{}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<20)
		if err := json.NewDecoder(c.Request.Body).Decode(&req); err != nil {
			writeOAuthRegisterError(c, "invalid_client_metadata", "invalid JSON registration request")
			return
		}
		seenURIs := make(map[string]struct{})
		redirectURIs := make([]string, 0, len(req.RedirectURIs))
		for _, raw := range req.RedirectURIs {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			if err := mcpclient.ValidateOAuthRedirectURISyntax(trimmed); err != nil {
				writeOAuthRegisterError(c, "invalid_redirect_uri", err.Error())
				return
			}
			if _, dup := seenURIs[trimmed]; dup {
				continue
			}
			seenURIs[trimmed] = struct{}{}
			redirectURIs = append(redirectURIs, trimmed)
		}
		if len(redirectURIs) == 0 {
			writeOAuthRegisterError(c, "invalid_redirect_uri", "at least one valid redirect_uri is required")
			return
		}
		if len(redirectURIs) > 50 {
			writeOAuthRegisterError(c, "invalid_redirect_uri", "too many redirect_uris")
			return
		}
		authMethod := strings.TrimSpace(req.TokenEndpointAuthMethod)
		if authMethod == "" {
			authMethod = "client_secret_basic"
		}
		if authMethod != "client_secret_basic" && authMethod != "client_secret_post" {
			writeOAuthRegisterError(c, "invalid_client_metadata", "supported token_endpoint_auth_method values are client_secret_basic and client_secret_post")
			return
		}
		for _, gt := range req.GrantTypes {
			if gt != "authorization_code" && gt != "refresh_token" {
				writeOAuthRegisterError(c, "invalid_client_metadata", "unsupported grant_type: "+gt)
				return
			}
		}
		for _, rt := range req.ResponseTypes {
			if rt != "code" {
				writeOAuthRegisterError(c, "invalid_client_metadata", "unsupported response_type: "+rt)
				return
			}
		}

		clientName, err := newDCRClientName()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "server_error", "error_description": "failed to generate client name"})
			return
		}
		description := strings.TrimSpace(req.Description)
		if description == "" {
			description = "Dynamic OAuth client"
		}
		displayName := strings.TrimSpace(req.ClientName)
		if displayName != "" {
			if len(displayName) > 120 {
				displayName = displayName[:120]
			}
			description = displayName + " (" + description + ")"
		}
		if len(description) > 200 {
			description = description[:200]
		}
		if _, err := s.mcpClientService.CreateClient(model.McpClient{
			Name:        clientName,
			Description: description,
			AllowList:   []byte(`["*"]`),
		}); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "server_error", "error_description": "failed to create OAuth client"})
			return
		}
		client, rawSecret, err := s.mcpClientService.ProvisionClientOAuth(clientName, &redirectURIs, false)
		if err != nil {
			_ = s.mcpClientService.DeleteClient(clientName)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "server_error", "error_description": "failed to enable OAuth for client"})
			return
		}
		registeredName := displayName
		if registeredName == "" {
			registeredName = clientName
		}
		c.JSON(http.StatusCreated, gin.H{
			"client_id":                  client.OAuthClientID,
			"client_secret":              rawSecret,
			"client_id_issued_at":        time.Now().Unix(),
			"client_secret_expires_at":   0,
			"client_name":                registeredName,
			"redirect_uris":              redirectURIs,
			"grant_types":                []string{"authorization_code", "refresh_token"},
			"response_types":             []string{"code"},
			"token_endpoint_auth_method": authMethod,
			"scope":                      "mcp",
		})
	}
}
