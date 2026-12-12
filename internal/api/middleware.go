package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/mcpjungle/mcpjungle/internal/model"
	"github.com/mcpjungle/mcpjungle/internal/service/calllog"
	"github.com/mcpjungle/mcpjungle/pkg/types"
)

// requireInitialized is middleware to reject requests to certain routes if the server is not initialized
func (s *Server) requireInitialized() gin.HandlerFunc {
	return func(c *gin.Context) {
		cfg, err := s.configService.GetConfig()
		if err != nil || !cfg.Initialized {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "server is not initialized"})
			return
		}
		// propagate the server mode in context for other middleware/handlers to use
		c.Set("mode", cfg.Mode)
		c.Next()
	}
}

// verifyUserAuthForAPIAccess is middleware that checks for a valid user token if the server is in enterprise mode.
// this middleware doesn't care about the role of the user, it just verifies that they're authenticated.
func (s *Server) verifyUserAuthForAPIAccess() gin.HandlerFunc {
	return func(c *gin.Context) {
		mode, exists := c.Get("mode")
		if !exists {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "server mode not found in context"})
			return
		}
		m, ok := mode.(model.ServerMode)
		if !ok {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "invalid server mode in context"})
			return
		}
		if m == model.ModeDev {
			// no auth is required in case of dev mode
			c.Next()
			return
		}

		authHeader := c.GetHeader("Authorization")
		token := strings.TrimPrefix(authHeader, "Bearer ")
		if token == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing access token"})
			return
		}

		// Verify that the token is valid and corresponds to a user
		authenticatedUser, err := s.userService.GetUserByAccessToken(token)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid access token: " + err.Error()})
			return
		}

		// Store user in context for potential role checks in subsequent handlers
		c.Set("user", authenticatedUser)
		c.Next()
	}
}

// requireAdminUser is middleware that ensures the authenticated user has an admin role when in enterprise mode.
// It assumes that verifyUserAuthForAPIAccess middleware has already run and set the user in context.
func (s *Server) requireAdminUser() gin.HandlerFunc {
	return func(c *gin.Context) {
		mode, exists := c.Get("mode")
		if !exists {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "server mode not found in context"})
			return
		}
		m, ok := mode.(model.ServerMode)
		if !ok {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "invalid server mode in context"})
			return
		}
		if m == model.ModeDev {
			// no admin check is required in dev mode
			c.Next()
			return
		}

		authenticatedUser, exists := c.Get("user")
		if !exists {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "user is not authenticated"})
			return
		}

		u, ok := authenticatedUser.(*model.User)
		if ok && u.Role == types.UserRoleAdmin {
			c.Next()
			return
		}

		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "user is not authorized to perform this action"})
	}
}

// requireServerMode is middleware that checks if the server is in a specific mode.
// If not, the request is rejected with a 403 Forbidden status.
// This is useful for routes that should only be accessible in certain modes (e.g., enterprise-only features).
// NOTE: ModeProd is supported for backwards compatibility, it is equivalent to ModeEnterprise.
func (s *Server) requireServerMode(m model.ServerMode) gin.HandlerFunc {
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

		if currentMode == m {
			// current mode matches the required mode, allow access
			c.Next()
			return
		}
		if model.IsEnterpriseMode(currentMode) && model.IsEnterpriseMode(m) {
			// both current and required modes are enterprise modes, allow access
			c.Next()
			return
		}
		// current mode does not match the required mode, reject the request
		c.AbortWithStatusJSON(
			http.StatusForbidden,
			gin.H{"error": fmt.Sprintf("this request is only allowed in %s mode", m)},
		)
	}
}

// checkAuthForMcpProxyAccess is middleware for MCP proxy that checks for a valid MCP client token
// if the server is in enterprise mode.
// In development mode, mcp clients do not require auth to access the MCP proxy.
func (s *Server) checkAuthForMcpProxyAccess() gin.HandlerFunc {
	return func(c *gin.Context) {
		mode, exists := c.Get("mode")
		if !exists {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "server mode not found in context"})
			return
		}
		m, ok := mode.(model.ServerMode)
		if !ok {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "invalid server mode in context"})
			return
		}

		// the gin context doesn't get passed down to the MCP proxy server, so we need to
		// set values in the underlying request's context to be able to access them from proxy.
		ctx := context.WithValue(c.Request.Context(), "mode", m)

		meta, isInitialize := s.extractInboundRequestMeta(c)
		ctx = calllog.WithRequestMeta(ctx, meta)
		c.Request = c.Request.WithContext(ctx)

		if m != model.ModeDev {
			token, ok := extractAuthSchemeToken(c.GetHeader("Authorization"), "Bearer")
			if !ok {
				metaURL := externalBaseURL(c) + "/.well-known/oauth-protected-resource" + c.Request.URL.Path
				c.Header("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s"`, metaURL))
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing MCP client access token"})
				return
			}
			client, boundResource, err := s.mcpClientService.GetClientByBearerTokenWithMeta(token, meta.ClientIP, meta.UserAgent)
			if err != nil {
				metaURL := externalBaseURL(c) + "/.well-known/oauth-protected-resource" + c.Request.URL.Path
				c.Header("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s", error="invalid_token"`, metaURL))
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid MCP client token"})
				return
			}
			if !isResourceAuthorizedForPath(boundResource, c.Request.URL.Path) {
				metaURL := externalBaseURL(c) + "/.well-known/oauth-protected-resource" + c.Request.URL.Path
				c.Header("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s", error="insufficient_scope"`, metaURL))
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "OAuth token is not authorized for this MCP resource endpoint"})
				return
			}

			clientPrefix := client.Name + " ("
			if meta.ClientName == "" {
				meta.ClientName = client.Name
			} else if meta.ClientName != client.Name && !strings.HasPrefix(meta.ClientName, clientPrefix) {
				meta.ClientName = fmt.Sprintf("%s (%s)", client.Name, meta.ClientName)
			}
			// Dynamically expand any "group:<name>" bindings into concrete server names
			// for this request so Tool Group updates take effect immediately without editing client ACLs.
			effectiveClient := s.expandClientGroupAllowList(client)
			// inject the authenticated MCP client in context for the proxy to use
			ctx = context.WithValue(c.Request.Context(), "client", effectiveClient)
			c.Request = c.Request.WithContext(ctx)
		}

		if s.callLogService != nil {
			if isInitialize && meta.SessionID != "" && meta.ClientName != "" {
				s.callLogService.Sessions().RememberClientInfo(meta.SessionID, meta.ClientName, meta.ClientVersion)
			}
			if c.Request.Method == http.MethodGet && strings.Contains(c.Request.URL.Path, "/sse") {
				s.callLogService.Sessions().TouchSession(*meta)
			}
		}

		c.Next()
		s.finalizeProxySession(c, meta, isInitialize)
	}
}

func (s *Server) finalizeProxySession(c *gin.Context, meta *calllog.RequestMeta, isInitialize bool) {
	if s.callLogService == nil {
		return
	}
	respSessionID := c.Writer.Header().Get("Mcp-Session-Id")
	sessionChanged := respSessionID != "" && respSessionID != meta.SessionID
	if sessionChanged {
		meta.SessionID = respSessionID
	}
	if !isInitialize && !sessionChanged {
		return
	}
	if meta.SessionID != "" && meta.ClientName != "" {
		s.callLogService.Sessions().RememberClientInfo(meta.SessionID, meta.ClientName, meta.ClientVersion)
	}
	s.callLogService.Sessions().TouchSession(*meta)
}

func (s *Server) extractInboundRequestMeta(c *gin.Context) (*calllog.RequestMeta, bool) {
	path := c.Request.URL.Path
	endpoint := path
	if c.Request.URL.RawQuery != "" {
		endpoint += "?" + c.Request.URL.RawQuery
	}

	transport := "streamable_http"
	if strings.Contains(path, "/sse") || strings.Contains(path, "/message") {
		transport = "sse"
	}

	sessionID := c.GetHeader("Mcp-Session-Id")
	if sessionID == "" {
		sessionID = c.Query("sessionId")
	}

	meta := &calllog.RequestMeta{
		ClientIP:     c.ClientIP(),
		RemoteAddr:   c.Request.RemoteAddr,
		ForwardedFor: c.GetHeader("X-Forwarded-For"),
		UserAgent:    c.GetHeader("User-Agent"),
		Endpoint:     endpoint,
		GroupName:    c.Param("name"),
		Transport:    transport,
		SessionID:    sessionID,
		Headers:      calllog.SanitizeHeaders(c.Request.Header),
	}

	isInitialize := false
	// Peek at small JSON-RPC POST bodies to extract jsonrpc id and initialize clientInfo
	// without consuming the stream needed by mcp-go handlers.
	if c.Request.Method == http.MethodPost && c.Request.Body != nil {
		const maxPeek = 128 * 1024
		bodyBytes, err := io.ReadAll(io.LimitReader(c.Request.Body, maxPeek+1))
		if err == nil {
			if len(bodyBytes) > maxPeek {
				// Restore unread remainder + peeked bytes untouched.
				c.Request.Body = io.NopCloser(io.MultiReader(bytes.NewReader(bodyBytes), c.Request.Body))
			} else {
				c.Request.Body = io.NopCloser(bytes.NewReader(bodyBytes))
				var rpc struct {
					ID     any    `json:"id"`
					Method string `json:"method"`
					Params struct {
						ClientInfo struct {
							Name    string `json:"name"`
							Version string `json:"version"`
						} `json:"clientInfo"`
					} `json:"params"`
				}
				if json.Unmarshal(bodyBytes, &rpc) == nil {
					if rpc.ID != nil {
						meta.JsonRpcID = fmt.Sprint(rpc.ID)
					}
					if rpc.Method == "initialize" {
						isInitialize = true
						meta.ClientName = rpc.Params.ClientInfo.Name
						meta.ClientVersion = rpc.Params.ClientInfo.Version
					}
				}
			}
		}
	}

	if s.callLogService != nil && meta.ClientName == "" && meta.SessionID != "" {
		if name, ver := s.callLogService.Sessions().LookupClientInfo(meta.SessionID); name != "" {
			meta.ClientName = name
			meta.ClientVersion = ver
		}
	}

	return meta, isInitialize
}

// expandClientGroupAllowList resolves any dynamic "group:<name>" entries in client.AllowList
// into their current effective MCP server names for this request.
// Missing or empty groups are skipped (fail-closed), and the original client struct is untouched.
func (s *Server) expandClientGroupAllowList(client *model.McpClient) *model.McpClient {
	if client == nil || s.toolGroupService == nil {
		return client
	}
	groupNames := client.AllowedGroupNames()
	if len(groupNames) == 0 {
		return client
	}
	var extraServers []string
	for _, groupName := range groupNames {
		servers, err := s.toolGroupService.ResolveEffectiveServers(groupName)
		if err != nil || len(servers) == 0 {
			continue
		}
		extraServers = append(extraServers, servers...)
	}
	return client.WithExpandedServers(extraServers)
}

// isResourceAuthorizedForPath enforces RFC 8707 resource binding for OAuth 2.1 access tokens.
// An empty boundResource allows any MCP endpoint permitted by the client's ACL.
func isResourceAuthorizedForPath(boundResource, reqPath string) bool {
	boundResource = strings.TrimSpace(boundResource)
	if boundResource == "" {
		return true
	}
	parsed, err := url.Parse(boundResource)
	if err != nil {
		return false
	}
	resPath := strings.TrimSuffix(parsed.Path, "/")
	if resPath == "" {
		return true
	}
	curPath := strings.TrimSuffix(reqPath, "/")
	if curPath == resPath {
		return true
	}
	// Allow companion SSE message endpoints belonging to the same bound SSE resource.
	if resPath == "/sse" && (curPath == "/message" || curPath == "/discovery/message") {
		return true
	}
	if strings.HasSuffix(resPath, "/sse") {
		prefix := strings.TrimSuffix(resPath, "/sse")
		if curPath == prefix+"/message" {
			return true
		}
	}
	return false
}
