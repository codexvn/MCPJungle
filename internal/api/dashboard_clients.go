package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/mcpjungle/mcpjungle/internal/model"
	"github.com/mcpjungle/mcpjungle/internal/service/mcpclient"
	"github.com/mcpjungle/mcpjungle/pkg/types"
)

type dashboardMcpClientSummary struct {
	Name               string                               `json:"name"`
	Description        string                               `json:"description"`
	AllowList          []string                             `json:"allow_list"`
	ResolvedServers    []string                             `json:"resolved_servers,omitempty"`
	TokenPreview       string                               `json:"token_preview"`
	OAuthEnabled       bool                                 `json:"oauth_enabled"`
	OAuthClientID      string                               `json:"oauth_client_id,omitempty"`
	OAuthSecretPreview string                               `json:"oauth_secret_preview,omitempty"`
	OAuthSecrets       []mcpclient.OAuthClientSecretSummary `json:"oauth_secrets,omitempty"`
	OAuthRedirectURIs  []string                             `json:"oauth_redirect_uris,omitempty"`
	OAuthActiveTokens  int64                                `json:"oauth_active_tokens"`
	CreatedAt          time.Time                            `json:"created_at"`
	UpdatedAt          time.Time                            `json:"updated_at"`
}

type dashboardMcpClientWithToken struct {
	dashboardMcpClientSummary
	AccessToken string `json:"access_token"`
}

type dashboardMcpClientOAuthResponse struct {
	dashboardMcpClientSummary
	OAuthClientSecret string                              `json:"oauth_client_secret,omitempty"`
	Secret            *mcpclient.OAuthClientSecretSummary `json:"secret,omitempty"`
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
	return s.toDashboardClientSummaryWithCounts(c, nil, nil)
}

func (s *Server) toDashboardClientSummaryWithCounts(
	c *model.McpClient,
	oauthCounts map[string]int64,
	oauthSecretsMap map[string][]mcpclient.OAuthClientSecretSummary,
) dashboardMcpClientSummary {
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
	var activeTokens int64
	if oauthCounts != nil {
		activeTokens = oauthCounts[c.Name]
	} else if c.IsOAuthEnabled() && s.mcpClientService != nil {
		activeTokens = s.mcpClientService.CountActiveOAuthTokensByClient()[c.Name]
	}
	var secrets []mcpclient.OAuthClientSecretSummary
	if oauthSecretsMap != nil {
		secrets = oauthSecretsMap[c.Name]
	} else if c.IsOAuthEnabled() && s.mcpClientService != nil {
		secrets = s.mcpClientService.ListClientOAuthSecrets(c)
	}
	return dashboardMcpClientSummary{
		Name:               c.Name,
		Description:        c.Description,
		AllowList:          allowList,
		ResolvedServers:    resolved,
		TokenPreview:       maskAccessToken(c.AccessToken),
		OAuthEnabled:       c.IsOAuthEnabled(),
		OAuthClientID:      c.OAuthClientID,
		OAuthSecretPreview: c.OAuthSecretPreview,
		OAuthSecrets:       secrets,
		OAuthRedirectURIs:  c.GetOAuthRedirectURIs(),
		OAuthActiveTokens:  activeTokens,
		CreatedAt:          c.CreatedAt.UTC(),
		UpdatedAt:          c.UpdatedAt.UTC(),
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
		oauthCounts := s.mcpClientService.CountActiveOAuthTokensByClient()
		oauthSecrets := s.mcpClientService.ListOAuthSecretsByClient()
		items := make([]dashboardMcpClientSummary, 0, len(clients))
		for _, cl := range clients {
			items = append(items, s.toDashboardClientSummaryWithCounts(cl, oauthCounts, oauthSecrets))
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

func bindOptionalJSON(c *gin.Context, dst any) bool {
	if c.Request.Body == nil || c.Request.ContentLength == 0 {
		return true
	}
	if err := c.ShouldBindJSON(dst); err != nil && !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return false
	}
	return true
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
		if !bindOptionalJSON(c, &req) {
			return
		}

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

func (s *Server) dashboardProvisionClientOAuthHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		name := strings.TrimSpace(c.Param("name"))
		if name == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "client name is required"})
			return
		}
		var req struct {
			RedirectURIs *[]string `json:"redirect_uris"`
			RotateSecret bool      `json:"rotate_secret"`
		}
		if !bindOptionalJSON(c, &req) {
			return
		}

		updated, rawSecret, err := s.mcpClientService.ProvisionClientOAuth(name, req.RedirectURIs, req.RotateSecret)
		if err != nil {
			handleServiceError(c, err)
			return
		}
		c.JSON(http.StatusOK, dashboardMcpClientOAuthResponse{
			dashboardMcpClientSummary: s.toDashboardClientSummary(updated),
			OAuthClientSecret:         rawSecret,
		})
	}
}

func (s *Server) dashboardDisableClientOAuthHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		name := strings.TrimSpace(c.Param("name"))
		if name == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "client name is required"})
			return
		}
		updated, err := s.mcpClientService.DisableClientOAuth(name)
		if err != nil {
			handleServiceError(c, err)
			return
		}
		c.JSON(http.StatusOK, s.toDashboardClientSummary(updated))
	}
}

func (s *Server) dashboardCreateClientOAuthSecretHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		name := strings.TrimSpace(c.Param("name"))
		if name == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "client name is required"})
			return
		}
		var req struct {
			Label string `json:"label"`
		}
		if !bindOptionalJSON(c, &req) {
			return
		}

		updated, summary, rawSecret, err := s.mcpClientService.CreateClientOAuthSecret(name, strings.TrimSpace(req.Label))
		if err != nil {
			handleServiceError(c, err)
			return
		}
		c.JSON(http.StatusCreated, dashboardMcpClientOAuthResponse{
			dashboardMcpClientSummary: s.toDashboardClientSummary(updated),
			OAuthClientSecret:         rawSecret,
			Secret:                    &summary,
		})
	}
}

func (s *Server) dashboardDeleteClientOAuthSecretHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		name := strings.TrimSpace(c.Param("name"))
		secretIDStr := strings.TrimSpace(c.Param("secretId"))
		if name == "" || secretIDStr == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "client name and secretId are required"})
			return
		}
		parsedID, err := strconv.ParseUint(secretIDStr, 10, 64)
		if err != nil || parsedID == 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid secretId"})
			return
		}
		updated, err := s.mcpClientService.DeleteClientOAuthSecret(name, uint(parsedID))
		if err != nil {
			handleServiceError(c, err)
			return
		}
		c.JSON(http.StatusOK, s.toDashboardClientSummary(updated))
	}
}

func (s *Server) dashboardRevokeClientOAuthTokensHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		name := strings.TrimSpace(c.Param("name"))
		if name == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "client name is required"})
			return
		}
		revoked, err := s.mcpClientService.RevokeClientOAuthTokens(name)
		if err != nil {
			handleServiceError(c, err)
			return
		}
		c.JSON(http.StatusOK, gin.H{"revoked": revoked})
	}
}

func (s *Server) dashboardListAllOAuthGrantsHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		grants, err := s.mcpClientService.ListActiveOAuthGrants("")
		if err != nil {
			handleServiceError(c, err)
			return
		}
		c.JSON(http.StatusOK, gin.H{"grants": grants})
	}
}

func (s *Server) dashboardListClientOAuthGrantsHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		name := strings.TrimSpace(c.Param("name"))
		if name == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "client name is required"})
			return
		}
		grants, err := s.mcpClientService.ListActiveOAuthGrants(name)
		if err != nil {
			handleServiceError(c, err)
			return
		}
		c.JSON(http.StatusOK, gin.H{"grants": grants})
	}
}

func (s *Server) dashboardRevokeClientOAuthGrantHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		name := strings.TrimSpace(c.Param("name"))
		familyID := strings.TrimSpace(c.Param("familyId"))
		if name == "" || familyID == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "client name and familyId are required"})
			return
		}
		revoked, err := s.mcpClientService.RevokeOAuthGrantFamily(name, familyID)
		if err != nil {
			handleServiceError(c, err)
			return
		}
		c.JSON(http.StatusOK, gin.H{"revoked": revoked, "family_id": familyID})
	}
}
