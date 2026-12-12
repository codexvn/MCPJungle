package mcpclient

import (
	"fmt"
	"strings"
	"time"

	"github.com/mcpjungle/mcpjungle/internal/model"
	"github.com/mcpjungle/mcpjungle/pkg/apierrors"
	"gorm.io/gorm"
)

// OAuthGrantSummary represents a single active per-device / per-authorization OAuth 2.1 grant family.
type OAuthGrantSummary struct {
	FamilyID         string     `json:"family_id"`
	ClientName       string     `json:"client_name"`
	OAuthClientID    string     `json:"oauth_client_id"`
	Scope            string     `json:"scope"`
	Resource         string     `json:"resource,omitempty"`
	ClientIP         string     `json:"client_ip,omitempty"`
	UserAgent        string     `json:"user_agent,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	LastUsedAt       *time.Time `json:"last_used_at,omitempty"`
	AccessExpiresAt  time.Time  `json:"access_expires_at"`
	RefreshExpiresAt time.Time  `json:"refresh_expires_at"`
}

func revokeClientOAuthTokensTx(tx *gorm.DB, name string, now time.Time) (int64, error) {
	if err := tx.Where("client_name = ?", name).Delete(&model.OAuthAuthorizationCode{}).Error; err != nil {
		return 0, err
	}
	res := tx.Model(&model.OAuthToken{}).
		Where("client_name = ? AND revoked_at IS NULL", name).
		Update("revoked_at", now)
	return res.RowsAffected, res.Error
}

// RevokeClientOAuthTokens immediately revokes all active OAuth tokens and pending codes for a client.
func (m *McpClientService) RevokeClientOAuthTokens(name string) (int64, error) {
	var revoked int64
	err := m.db.Transaction(func(tx *gorm.DB) error {
		n, err := revokeClientOAuthTokensTx(tx, name, time.Now())
		revoked = n
		return err
	})
	return revoked, err
}

// CountActiveOAuthTokensByClient returns the count of active OAuth grant families grouped by client name.
func (m *McpClientService) CountActiveOAuthTokensByClient() map[string]int64 {
	counts := make(map[string]int64)
	type row struct {
		ClientName string
		Cnt        int64
	}
	var rows []row
	_ = m.db.Model(&model.OAuthToken{}).
		Select("client_name, COUNT(DISTINCT family_id) AS cnt").
		Where("revoked_at IS NULL AND rotated_at IS NULL AND refresh_expires_at > ?", time.Now()).
		Group("client_name").
		Scan(&rows).Error
	for _, r := range rows {
		counts[r.ClientName] = r.Cnt
	}
	return counts
}

// ListActiveOAuthGrants returns active per-device OAuth 2.1 grants (one entry per FamilyID).
// When clientName is empty, grants across all MCP clients are returned.
func (m *McpClientService) ListActiveOAuthGrants(clientName string) ([]OAuthGrantSummary, error) {
	tx := m.db.Model(&model.OAuthToken{}).
		Where("revoked_at IS NULL AND rotated_at IS NULL AND refresh_expires_at > ?", time.Now())
	if trimmed := strings.TrimSpace(clientName); trimmed != "" {
		tx = tx.Where("client_name = ?", trimmed)
	}
	var rows []model.OAuthToken
	if err := tx.Order("id DESC").Find(&rows).Error; err != nil {
		return nil, err
	}

	seen := make(map[string]struct{}, len(rows))
	grants := make([]OAuthGrantSummary, 0, len(rows))
	for _, r := range rows {
		if _, dup := seen[r.FamilyID]; dup {
			continue
		}
		seen[r.FamilyID] = struct{}{}
		createdAt := r.GrantCreatedAt
		if createdAt.IsZero() {
			createdAt = r.CreatedAt
		}
		var lastUsed *time.Time
		if r.LastUsedAt != nil {
			t := r.LastUsedAt.UTC()
			lastUsed = &t
		}
		grants = append(grants, OAuthGrantSummary{
			FamilyID:         r.FamilyID,
			ClientName:       r.ClientName,
			OAuthClientID:    r.OAuthClientID,
			Scope:            r.Scope,
			Resource:         r.Resource,
			ClientIP:         r.ClientIP,
			UserAgent:        r.UserAgent,
			CreatedAt:        createdAt.UTC(),
			LastUsedAt:       lastUsed,
			AccessExpiresAt:  r.AccessExpiresAt.UTC(),
			RefreshExpiresAt: r.RefreshExpiresAt.UTC(),
		})
	}
	return grants, nil
}

// RevokeOAuthGrantFamily immediately revokes a single OAuth 2.1 grant family (one device/session)
// without affecting other grants belonging to the same MCP client.
func (m *McpClientService) RevokeOAuthGrantFamily(clientName, familyID string) (int64, error) {
	familyID = strings.TrimSpace(familyID)
	if familyID == "" {
		return 0, fmt.Errorf("family_id is required: %w", apierrors.ErrInvalidInput)
	}
	tx := m.db.Model(&model.OAuthToken{}).
		Where("family_id = ? AND revoked_at IS NULL", familyID)
	if trimmed := strings.TrimSpace(clientName); trimmed != "" {
		tx = tx.Where("client_name = ?", trimmed)
	}
	res := tx.Update("revoked_at", time.Now())
	return res.RowsAffected, res.Error
}
