package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mcpjungle/mcpjungle/internal/model"
	"github.com/mcpjungle/mcpjungle/pkg/types"
)

const (
	dashboardSessionCookieName = "mcpjungle_dashboard_session"
	dashboardSessionTTLEnvVar  = "MCPJUNGLE_DASHBOARD_SESSION_TTL"
	defaultDashboardSessionTTL = 30 * 24 * time.Hour
	minDashboardSessionTTL     = time.Minute
	maxDashboardRenewInterval  = time.Hour
	maxRevokedDashboardJTI     = 512
	dashboardCookieVersion     = "v1"
)

type dashboardAuthUser struct {
	Username string `json:"username"`
	Role     string `json:"role"`
}

type dashboardAuthStatusResponse struct {
	Initialized   bool               `json:"initialized"`
	Mode          string             `json:"mode"`
	AuthRequired  bool               `json:"auth_required"`
	Authenticated bool               `json:"authenticated"`
	User          *dashboardAuthUser `json:"user,omitempty"`
}

type parsedDashboardCookie struct {
	Username string
	IssuedAt time.Time
	Expires  time.Time
	JTI      string
	Payload  string
	SigHex   string
}

// dashboardSessionTTL resolves the configured dashboard session TTL from
// MCPJUNGLE_DASHBOARD_SESSION_TTL (accepts Go durations like "168h" or day shorthand like "7d"/"30d").
func dashboardSessionTTL() time.Duration {
	raw := strings.TrimSpace(os.Getenv(dashboardSessionTTLEnvVar))
	if raw == "" {
		return defaultDashboardSessionTTL
	}
	if strings.HasSuffix(strings.ToLower(raw), "d") {
		daysStr := strings.TrimSpace(raw[:len(raw)-1])
		if days, err := strconv.Atoi(daysStr); err == nil && days > 0 {
			d := time.Duration(days) * 24 * time.Hour
			if d >= minDashboardSessionTTL {
				return d
			}
		}
		return defaultDashboardSessionTTL
	}
	if d, err := time.ParseDuration(raw); err == nil && d >= minDashboardSessionTTL {
		return d
	}
	return defaultDashboardSessionTTL
}

func dashboardRenewInterval(ttl time.Duration) time.Duration {
	half := ttl / 2
	if half > maxDashboardRenewInterval {
		return maxDashboardRenewInterval
	}
	if half < time.Second {
		return time.Second
	}
	return half
}

func generateDashboardJTI() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func dashboardSigningKey(accessToken string) []byte {
	sum := sha256.Sum256([]byte("mcpjungle-dashboard-session-v1:" + accessToken))
	return sum[:]
}

func signDashboardCookie(username, accessToken, jti string, issuedAt, expiresAt time.Time) string {
	userB64 := base64.RawURLEncoding.EncodeToString([]byte(username))
	payload := fmt.Sprintf(
		"%s.%s.%d.%d.%s",
		dashboardCookieVersion,
		userB64,
		issuedAt.Unix(),
		expiresAt.Unix(),
		jti,
	)
	mac := hmac.New(sha256.New, dashboardSigningKey(accessToken))
	_, _ = mac.Write([]byte(payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return payload + "." + sig
}

func parseDashboardCookie(raw string) (*parsedDashboardCookie, bool) {
	parts := strings.Split(raw, ".")
	if len(parts) != 6 || parts[0] != dashboardCookieVersion {
		return nil, false
	}
	userBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(userBytes) == 0 {
		return nil, false
	}
	iatUnix, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || iatUnix <= 0 {
		return nil, false
	}
	expUnix, err := strconv.ParseInt(parts[3], 10, 64)
	if err != nil || expUnix <= iatUnix {
		return nil, false
	}
	if parts[4] == "" || len(parts[5]) != 64 {
		return nil, false
	}
	return &parsedDashboardCookie{
		Username: string(userBytes),
		IssuedAt: time.Unix(iatUnix, 0),
		Expires:  time.Unix(expUnix, 0),
		JTI:      parts[4],
		Payload:  strings.Join(parts[:5], "."),
		SigHex:   parts[5],
	}, true
}

func isSecureRequest(c *gin.Context) bool {
	if c.Request.TLS != nil {
		return true
	}
	return isTrustedProxyPeer(c) && strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")
}

func (s *Server) revokeDashboardJTI(jti string, expiresAt time.Time) {
	if jti == "" {
		return
	}
	now := time.Now()
	s.dashboardAuthMu.Lock()
	defer s.dashboardAuthMu.Unlock()
	if s.revokedDashboardSessions == nil {
		s.revokedDashboardSessions = make(map[string]time.Time)
	}
	for k, exp := range s.revokedDashboardSessions {
		if now.After(exp) {
			delete(s.revokedDashboardSessions, k)
		}
	}
	if len(s.revokedDashboardSessions) >= maxRevokedDashboardJTI {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, exp := range s.revokedDashboardSessions {
			if first || exp.Before(oldestExp) {
				first = false
				oldestKey = k
				oldestExp = exp
			}
		}
		if oldestKey != "" {
			delete(s.revokedDashboardSessions, oldestKey)
		}
	}
	s.revokedDashboardSessions[jti] = expiresAt
}

func (s *Server) isDashboardJTIRevoked(jti string) bool {
	if jti == "" {
		return false
	}
	s.dashboardAuthMu.RLock()
	exp, ok := s.revokedDashboardSessions[jti]
	s.dashboardAuthMu.RUnlock()
	if !ok {
		return false
	}
	return time.Now().Before(exp)
}

func (s *Server) createDashboardSessionCookieValue(u *model.User, ttl time.Duration) (string, error) {
	jti, err := generateDashboardJTI()
	if err != nil {
		return "", err
	}
	now := time.Now()
	return signDashboardCookie(u.Username, u.AccessToken, jti, now, now.Add(ttl)), nil
}

// resolveDashboardAdminFromSession verifies the signed cookie against the current admin user
// and returns (user, renewedCookieValue, ok). When renewedCookieValue is non-empty, the caller
// should emit an updated Set-Cookie header for sliding expiration.
func (s *Server) resolveDashboardAdminFromSession(rawCookie string) (*model.User, string, bool) {
	if rawCookie == "" || s.userService == nil {
		return nil, "", false
	}
	parsed, ok := parseDashboardCookie(rawCookie)
	if !ok {
		return nil, "", false
	}
	now := time.Now()
	if !now.Before(parsed.Expires) {
		return nil, "", false
	}
	if s.isDashboardJTIRevoked(parsed.JTI) {
		return nil, "", false
	}

	u, err := s.userService.GetUserByUsername(parsed.Username)
	if err != nil || u.Role != types.UserRoleAdmin {
		return nil, "", false
	}

	mac := hmac.New(sha256.New, dashboardSigningKey(u.AccessToken))
	_, _ = mac.Write([]byte(parsed.Payload))
	expectedHex := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(expectedHex), []byte(parsed.SigHex)) != 1 {
		// Signature mismatch (tampered cookie or admin token was rotated).
		return nil, "", false
	}

	ttl := dashboardSessionTTL()
	renewed := ""
	if now.Sub(parsed.IssuedAt) >= dashboardRenewInterval(ttl) {
		renewed = signDashboardCookie(u.Username, u.AccessToken, parsed.JTI, now, now.Add(ttl))
	}
	return u, renewed, true
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func isSameOriginRequest(c *gin.Context) bool {
	if fetchSite := strings.ToLower(strings.TrimSpace(c.GetHeader("Sec-Fetch-Site"))); fetchSite == "cross-site" {
		return false
	}
	origin := strings.TrimSpace(c.GetHeader("Origin"))
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return false
	}
	return strings.EqualFold(parsed.Host, externalRequestHost(c)) || strings.EqualFold(parsed.Host, c.Request.Host)
}

func (s *Server) resolveDashboardAdminFromRequest(c *gin.Context) (user *model.User, status int, errMsg string) {
	// 1. Check HttpOnly dashboard session cookie first (works for fetch, EventSource SSE, and downloads).
	if rawCookie, err := c.Cookie(dashboardSessionCookieName); err == nil && rawCookie != "" {
		if u, renewedCookie, ok := s.resolveDashboardAdminFromSession(rawCookie); ok {
			if isMutatingMethod(c.Request.Method) && !isSameOriginRequest(c) {
				return nil, http.StatusForbidden, "cross-origin mutating request rejected"
			}
			if renewedCookie != "" {
				setDashboardSessionCookie(c, renewedCookie, dashboardSessionTTL())
			}
			return u, http.StatusOK, ""
		}
	}

	// 2. Also accept Authorization: Bearer <admin-token> for scripts/tests and direct API usage.
	if token, ok := extractAuthSchemeToken(c.GetHeader("Authorization"), "Bearer"); ok && s.userService != nil {
		u, err := s.userService.GetUserByAccessToken(token)
		if err != nil {
			return nil, http.StatusUnauthorized, "invalid access token"
		}
		if u.Role != types.UserRoleAdmin {
			return nil, http.StatusForbidden, "admin privileges required to access the dashboard"
		}
		return u, http.StatusOK, ""
	}

	return nil, http.StatusUnauthorized, "authentication required"
}

func setDashboardSessionCookie(c *gin.Context, cookieValue string, ttl time.Duration) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(
		dashboardSessionCookieName,
		cookieValue,
		int(ttl.Seconds()),
		"/",
		"",
		isSecureRequest(c),
		true,
	)
}

func clearDashboardSessionCookie(c *gin.Context) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(
		dashboardSessionCookieName,
		"",
		-1,
		"/",
		"",
		isSecureRequest(c),
		true,
	)
}

// requireDashboardAdminAuth allows unauthenticated dashboard access in development mode,
// and requires an authenticated Admin session cookie (or Admin Bearer token) in Enterprise mode.
func (s *Server) requireDashboardAdminAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		mode, exists := c.Get("mode")
		if !exists {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "server mode not found in context"})
			return
		}
		currentMode, ok := mode.(model.ServerMode)
		if !ok {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "invalid server mode in context"})
			return
		}
		if currentMode == model.ModeDev {
			c.Next()
			return
		}

		u, status, errMsg := s.resolveDashboardAdminFromRequest(c)
		if u == nil {
			c.AbortWithStatusJSON(status, gin.H{"error": errMsg})
			return
		}
		c.Set("user", u)
		c.Next()
	}
}

func (s *Server) dashboardAuthStatusHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		cfg, err := s.configService.GetConfig()
		if err != nil || !cfg.Initialized {
			c.JSON(http.StatusOK, dashboardAuthStatusResponse{
				Initialized:   false,
				Mode:          "",
				AuthRequired:  false,
				Authenticated: false,
			})
			return
		}

		if cfg.Mode == model.ModeDev {
			c.JSON(http.StatusOK, dashboardAuthStatusResponse{
				Initialized:   true,
				Mode:          string(cfg.Mode),
				AuthRequired:  false,
				Authenticated: true,
			})
			return
		}

		u, _, _ := s.resolveDashboardAdminFromRequest(c)
		resp := dashboardAuthStatusResponse{
			Initialized:   true,
			Mode:          string(cfg.Mode),
			AuthRequired:  true,
			Authenticated: u != nil,
		}
		if u != nil {
			resp.User = &dashboardAuthUser{
				Username: u.Username,
				Role:     string(u.Role),
			}
		}
		c.JSON(http.StatusOK, resp)
	}
}

func (s *Server) dashboardAuthLoginHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		mode := c.MustGet("mode").(model.ServerMode)
		if mode == model.ModeDev {
			c.JSON(http.StatusOK, dashboardAuthStatusResponse{
				Initialized:   true,
				Mode:          string(mode),
				AuthRequired:  false,
				Authenticated: true,
			})
			return
		}

		var req struct {
			Token string `json:"token"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid login request"})
			return
		}
		token := strings.TrimSpace(req.Token)
		if token == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "admin access token is required"})
			return
		}

		ip := c.ClientIP()
		if !s.authLimiter.allow(ip) {
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many failed login attempts, please retry later"})
			return
		}

		u, err := s.userService.GetUserByAccessToken(token)
		if err != nil {
			s.authLimiter.recordFailure(ip)
			c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid access token"})
			return
		}
		if u.Role != types.UserRoleAdmin {
			s.authLimiter.recordFailure(ip)
			c.JSON(http.StatusForbidden, gin.H{"error": "admin privileges required to access the dashboard"})
			return
		}
		s.authLimiter.reset(ip)

		ttl := dashboardSessionTTL()
		cookieVal, err := s.createDashboardSessionCookieValue(u, ttl)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create dashboard session"})
			return
		}
		setDashboardSessionCookie(c, cookieVal, ttl)

		c.JSON(http.StatusOK, dashboardAuthStatusResponse{
			Initialized:   true,
			Mode:          string(mode),
			AuthRequired:  true,
			Authenticated: true,
			User: &dashboardAuthUser{
				Username: u.Username,
				Role:     string(u.Role),
			},
		})
	}
}

func (s *Server) dashboardAuthLogoutHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		if !isSameOriginRequest(c) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "cross-origin mutating request rejected"})
			return
		}
		if rawCookie, err := c.Cookie(dashboardSessionCookieName); err == nil && rawCookie != "" {
			if parsed, ok := parseDashboardCookie(rawCookie); ok {
				s.revokeDashboardJTI(parsed.JTI, parsed.Expires)
			}
		}
		clearDashboardSessionCookie(c)
		c.JSON(http.StatusOK, gin.H{"authenticated": false})
	}
}
