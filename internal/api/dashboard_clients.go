package api

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mcpjungle/mcpjungle/internal/model"
	"github.com/mcpjungle/mcpjungle/pkg/types"
)

type dashboardMcpClientSummary struct {
	Name            string    `json:"name"`
	Description     string    `json:"description"`
	AllowList       []string  `json:"allow_list"`
	ResolvedServers []string  `json:"resolved_servers,omitempty"`
	TokenPreview    string    `json:"token_preview"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type dashboardMcpClientWithToken struct {
	dashboardMcpClientSummary
	AccessToken string `json:"access_token"`
}

type dashboardMcpClientsResponse struct {
	Clients []dashboardMcpClientSummary `json:"clients"`
}

func maskAccessToken(token string) string {
	token = strings.TrimSpace(token)
	if len(token) == 0 {
		return ""
	}
	if len(token) <= 8 {
		return "••••••••"
	}
	return token[:4] + "••••" + token[len(token)-4:]
}

func parseAllowListJSON(raw []byte) []string {
	if len(raw) == 0 {
		return []string{}
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil || list == nil {
		return []string{}
	}
	return list
}

func normalizeAllowList(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func (s *Server) toDashboardClientSummary(c *model.McpClient) dashboardMcpClientSummary {
	allowList := parseAllowListJSON(c.AllowList)
	var resolved []string
	if len(c.AllowedGroupNames()) > 0 {
		expanded := s.expandClientGroupAllowList(c)
		seen := make(map[string]struct{})
		for _, entry := range parseAllowListJSON(expanded.AllowList) {
			if strings.HasPrefix(entry, types.AllowToolGroupPrefix) {
				continue
			}
			if _, dup := seen[entry]; !dup {
				seen[entry] = struct{}{}
				resolved = append(resolved, entry)
			}
		}
		sort.Strings(resolved)
	}
	return dashboardMcpClientSummary{
		Name:            c.Name,
		Description:     c.Description,
		AllowList:       allowList,
		ResolvedServers: resolved,
		TokenPreview:    maskAccessToken(c.AccessToken),
		CreatedAt:       c.CreatedAt.UTC(),
		UpdatedAt:       c.UpdatedAt.UTC(),
	}
}

func (s *Server) dashboardListClientsHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		clients, err := s.mcpClientService.ListClients()
		if err != nil {
			handleServiceError(c, err)
			return
		}
		sort.Slice(clients, func(i, j int) bool {
			return clients[i].Name < clients[j].Name
		})
		items := make([]dashboardMcpClientSummary, 0, len(clients))
		for _, cl := range clients {
			items = append(items, s.toDashboardClientSummary(cl))
		}
		c.JSON(http.StatusOK, dashboardMcpClientsResponse{Clients: items})
	}
}

func (s *Server) dashboardCreateClientHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		var req struct {
			Name        string   `json:"name"`
			Description string   `json:"description"`
			AllowList   []string `json:"allow_list"`
			AccessToken string   `json:"access_token"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "client name is required"})
			return
		}

		allowListJSON, err := json.Marshal(normalizeAllowList(req.AllowList))
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid allow_list"})
			return
		}

		created, err := s.mcpClientService.CreateClient(model.McpClient{
			Name:        name,
			Description: strings.TrimSpace(req.Description),
			AllowList:   allowListJSON,
			AccessToken: strings.TrimSpace(req.AccessToken),
		})
		if err != nil {
			handleServiceError(c, err)
			return
		}

		c.JSON(http.StatusCreated, dashboardMcpClientWithToken{
			dashboardMcpClientSummary: s.toDashboardClientSummary(created),
			AccessToken:               created.AccessToken,
		})
	}
}

func (s *Server) dashboardUpdateClientHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		name := strings.TrimSpace(c.Param("name"))
		if name == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "client name is required"})
			return
		}
		var req struct {
			Description string   `json:"description"`
			AllowList   []string `json:"allow_list"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}

		updated, err := s.mcpClientService.UpdateClientConfig(
			name,
			strings.TrimSpace(req.Description),
			normalizeAllowList(req.AllowList),
		)
		if err != nil {
			handleServiceError(c, err)
			return
		}
		c.JSON(http.StatusOK, s.toDashboardClientSummary(updated))
	}
}

func (s *Server) dashboardRotateClientTokenHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		name := strings.TrimSpace(c.Param("name"))
		if name == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "client name is required"})
			return
		}
		var req struct {
			AccessToken string `json:"access_token"`
		}
		// Optional body; empty body generates a random token.
		_ = c.ShouldBindJSON(&req)

		updated, err := s.mcpClientService.RotateClientToken(name, strings.TrimSpace(req.AccessToken))
		if err != nil {
			handleServiceError(c, err)
			return
		}
		c.JSON(http.StatusOK, dashboardMcpClientWithToken{
			dashboardMcpClientSummary: s.toDashboardClientSummary(updated),
			AccessToken:               updated.AccessToken,
		})
	}
}

func (s *Server) dashboardDeleteClientHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		name := strings.TrimSpace(c.Param("name"))
		if name == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "client name is required"})
			return
		}
		if err := s.mcpClientService.DeleteClient(name); err != nil {
			handleServiceError(c, err)
			return
		}
		c.Status(http.StatusNoContent)
	}
}
