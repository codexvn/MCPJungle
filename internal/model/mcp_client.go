package model

import (
	"encoding/json"
	"strings"

	"github.com/mcpjungle/mcpjungle/pkg/types"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// McpClient represents MCP clients and their access to the MCP Servers provided MCPJungle MCP server
type McpClient struct {
	gorm.Model

	Name        string `json:"name" gorm:"uniqueIndex;not null"`
	Description string `json:"description"`

	AccessToken string `json:"access_token" gorm:"unique; not null"`

	// AllowList contains a list of MCP Server names (or dynamic "group:<name>" entries)
	// that this client is allowed to view and call.
	// Storing the list as a JSON array keeps compatibility with the existing schema.
	AllowList datatypes.JSON `json:"allow_list" gorm:"type:jsonb; not null"`

	// Optional OAuth 2.1 credentials for browser/cloud MCP clients (e.g. Gemini, Claude, ChatGPT).
	// When OAuthClientID is non-empty and OAuthClientSecretHash is set, this client can
	// authenticate via OAuth 2.1 Authorization Code + PKCE (S256) in addition to static Bearer tokens.
	OAuthClientID         string         `json:"oauth_client_id,omitempty" gorm:"index"`
	OAuthClientSecretHash string         `json:"-"`
	OAuthSecretPreview    string         `json:"oauth_secret_preview,omitempty"`
	OAuthRedirectURIs     datatypes.JSON `json:"oauth_redirect_uris,omitempty" gorm:"type:jsonb"`
}

// IsOAuthEnabled returns true if OAuth 2.1 is enabled for this client.
func (c *McpClient) IsOAuthEnabled() bool {
	return c != nil && strings.TrimSpace(c.OAuthClientID) != ""
}

// GetOAuthRedirectURIs returns the configured exact redirect URI allow-list (empty means any HTTPS/loopback URI with admin consent).
func (c *McpClient) GetOAuthRedirectURIs() []string {
	if c == nil || len(c.OAuthRedirectURIs) == 0 {
		return []string{}
	}
	var uris []string
	if err := json.Unmarshal(c.OAuthRedirectURIs, &uris); err != nil || uris == nil {
		return []string{}
	}
	return uris
}

// CheckHasServerAccess returns true if this client has access to the specified MCP server.
// Dynamic "group:<name>" entries are skipped here and must be expanded into concrete server
// names at request time via WithExpandedServers (fail-closed).
func (c *McpClient) CheckHasServerAccess(serverName string) bool {
	if c.AllowList == nil || serverName == "" {
		return false
	}
	var allowedServers []string
	if err := json.Unmarshal(c.AllowList, &allowedServers); err != nil {
		return false
	}
	for _, allowed := range allowedServers {
		if strings.HasPrefix(allowed, types.AllowToolGroupPrefix) {
			continue
		}
		// If the client's allow list contains wildcard, then it is allowed to access all mcp servers
		if allowed == types.AllowAllMcpServers || allowed == serverName {
			return true
		}
	}
	return false
}

// AllowedGroupNames extracts distinct Tool Group names referenced via "group:<name>" entries in AllowList.
func (c *McpClient) AllowedGroupNames() []string {
	if c == nil || c.AllowList == nil {
		return nil
	}
	var entries []string
	if err := json.Unmarshal(c.AllowList, &entries); err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var groups []string
	for _, entry := range entries {
		if !strings.HasPrefix(entry, types.AllowToolGroupPrefix) {
			continue
		}
		name := strings.TrimSpace(strings.TrimPrefix(entry, types.AllowToolGroupPrefix))
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		groups = append(groups, name)
	}
	return groups
}

// WithExpandedServers returns a shallow copy of McpClient whose in-memory AllowList
// includes extraServers merged with existing direct server entries (preserving wildcard "*").
// The original McpClient instance is never mutated.
func (c *McpClient) WithExpandedServers(extraServers []string) *McpClient {
	if c == nil || len(extraServers) == 0 {
		return c
	}
	var existing []string
	if c.AllowList != nil {
		_ = json.Unmarshal(c.AllowList, &existing)
	}
	seen := make(map[string]struct{}, len(existing)+len(extraServers))
	merged := make([]string, 0, len(existing)+len(extraServers))
	for _, entry := range existing {
		if _, dup := seen[entry]; !dup {
			seen[entry] = struct{}{}
			merged = append(merged, entry)
		}
	}
	for _, srv := range extraServers {
		srv = strings.TrimSpace(srv)
		if srv == "" || strings.HasPrefix(srv, types.AllowToolGroupPrefix) {
			continue
		}
		if _, dup := seen[srv]; !dup {
			seen[srv] = struct{}{}
			merged = append(merged, srv)
		}
	}
	encoded, err := json.Marshal(merged)
	if err != nil {
		return c
	}
	cp := *c
	cp.AllowList = encoded
	return &cp
}
