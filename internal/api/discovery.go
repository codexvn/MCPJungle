package api

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/mcpjungle/mcpjungle/internal/service/mcp"
)

const (
	// discoveryModeQueryKey is the MCP endpoint query parameter that selects the
	// proxy behavior for a single request.
	discoveryModeQueryKey = "mode"

	// discoveryModeQueryValue is the value that routes a request to the
	// discovery-mode MCP server.
	discoveryModeQueryValue = "discovery"

	// discoveryExplainQueryKey opts into requiring a human-readable call intent
	// description parameter (`__description`) via `write` | `all` (with `1`/`true` -> `write`)
	// on discovery execute meta-tools and eager proxy tools.
	discoveryExplainQueryKey = "explain"
)

// isDiscoveryModeRequest reports whether the client asked for discovery mode on
// the MCP proxy endpoint.
func isDiscoveryModeRequest(c *gin.Context) bool {
	return c.Query(discoveryModeQueryKey) == discoveryModeQueryValue
}

// applyDiscoveryExplainContext attaches the requested explain mode (if any)
// to the request context so tools/list dynamically augments tool schemas in both
// discovery and eager proxy modes.
func applyDiscoveryExplainContext(c *gin.Context) {
	mode := mcp.ParseDiscoveryExplainMode(c.Query(discoveryExplainQueryKey))
	if mode == mcp.DiscoveryExplainOff {
		return
	}
	c.Request = c.Request.WithContext(mcp.WithDiscoveryExplainMode(c.Request.Context(), mode))
}

// mcpProxyDispatchHandler routes MCP proxy requests to the discovery-mode server
// when the client opts in with the discovery query parameter, and to the eager
// proxy otherwise. Authentication middleware runs before this handler, so both
// modes share the same client identity and request context.
func (s *Server) mcpProxyDispatchHandler(eager http.Handler) gin.HandlerFunc {
	return func(c *gin.Context) {
		applyDiscoveryExplainContext(c)
		if isDiscoveryModeRequest(c) {
			s.discoveryMu.RLock()
			h := s.discoveryMcpHandler
			s.discoveryMu.RUnlock()
			if h != nil {
				h.ServeHTTP(c.Writer, c.Request)
				return
			}
		}
		eager.ServeHTTP(c.Writer, c.Request)
	}
}

// sseProxyDispatchHandler routes legacy SSE connection setup to the
// discovery-mode SSE server when the client opts in with the discovery query
// parameter. Discovery sessions advertise their own message endpoint, so
// message routing never mixes the two servers.
func (s *Server) sseProxyDispatchHandler(eager http.Handler) gin.HandlerFunc {
	return func(c *gin.Context) {
		applyDiscoveryExplainContext(c)
		if isDiscoveryModeRequest(c) {
			s.discoveryMu.RLock()
			h := s.discoverySseHandler
			s.discoveryMu.RUnlock()
			if h != nil {
				h.ServeHTTP(c.Writer, c.Request)
				return
			}
		}
		eager.ServeHTTP(c.Writer, c.Request)
	}
}

func (s *Server) discoverySseMessageDispatchHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		applyDiscoveryExplainContext(c)
		s.discoveryMu.RLock()
		h := s.discoverySseMessageHandler
		s.discoveryMu.RUnlock()
		if h == nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "discovery SSE endpoint not available"})
			return
		}
		h.ServeHTTP(c.Writer, c.Request)
	}
}
