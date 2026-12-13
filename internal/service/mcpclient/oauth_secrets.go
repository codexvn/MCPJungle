package mcpclient

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mcpjungle/mcpjungle/internal/model"
	"github.com/mcpjungle/mcpjungle/pkg/apierrors"
	"gorm.io/gorm"
)

const (
	OAuthAuthCodeTTL         = 5 * time.Minute
	OAuthAccessTokenTTL      = 24 * time.Hour
	OAuthRefreshTokenTTL     = 30 * 24 * time.Hour
	OAuthRotationGracePeriod = 2 * time.Minute

	OAuthAccessTokenTTLEnvVar = "MCPJUNGLE_OAUTH_ACCESS_TOKEN_TTL"

	oauthClientIDPrefix     = "mcj_cid_"
	oauthClientSecretPrefix = "mcj_cs_"
	oauthAuthCodePrefix     = "mcj_ac_"
	oauthAccessTokenPrefix  = "mcj_at_"
	oauthRefreshTokenPrefix = "mcj_rt_"
)

// ResolveOAuthAccessTokenTTL returns the configured OAuth access token TTL from
// MCPJUNGLE_OAUTH_ACCESS_TOKEN_TTL (accepts Go durations like "24h"/"30m" or day shorthand like "7d"),
// falling back to OAuthAccessTokenTTL (24h) when unset or invalid.
func ResolveOAuthAccessTokenTTL() time.Duration {
	raw := strings.TrimSpace(os.Getenv(OAuthAccessTokenTTLEnvVar))
	if raw == "" {
		return OAuthAccessTokenTTL
	}
	if strings.HasSuffix(strings.ToLower(raw), "d") {
		daysStr := strings.TrimSpace(raw[:len(raw)-1])
		if days, err := strconv.Atoi(daysStr); err == nil && days > 0 {
			return time.Duration(days) * 24 * time.Hour
		}
		return OAuthAccessTokenTTL
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d
	}
	return OAuthAccessTokenTTL
}

// OAuthError represents a standards-compliant OAuth 2.1 error response (RFC 6749 §5.2).
type OAuthError struct {
	Code        string
	Description string
	StatusCode  int
}

func (e *OAuthError) Error() string {
	if e.Description != "" {
		return e.Code + ": " + e.Description
	}
	return e.Code
}

func newOAuthError(status int, code, desc string) *OAuthError {
	return &OAuthError{
		Code:        code,
		Description: desc,
		StatusCode:  status,
	}
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func randomOAuthHex(prefix string, numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf), nil
}

func maskOAuthSecret(raw string) string {
	if len(raw) <= 12 {
		return "••••••••"
	}
	return raw[:8] + "••••" + raw[len(raw)-4:]
}

func truncateOAuthMeta(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// ValidateOAuthRedirectURISyntax ensures a redirect URI is an absolute HTTPS URL
// (or loopback HTTP for local development tools) without fragments or embedded userinfo.
func ValidateOAuthRedirectURISyntax(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("redirect_uri is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" {
		return fmt.Errorf("redirect_uri must be an absolute URL")
	}
	if parsed.Fragment != "" || strings.Contains(trimmed, "#") {
		return fmt.Errorf("redirect_uri must not contain a fragment")
	}
	if parsed.User != nil {
		return fmt.Errorf("redirect_uri must not contain userinfo")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme == "https" || (scheme == "http" && isLoopbackHost(parsed.Hostname())) {
		return nil
	}
	return fmt.Errorf("redirect_uri must use https (or http for localhost/loopback)")
}

// ValidateOAuthRedirectURI verifies redirect_uri syntax and, when configured on the client,
// enforces exact match against OAuthRedirectURIs.
func ValidateOAuthRedirectURI(client *model.McpClient, redirectURI string) error {
	if err := ValidateOAuthRedirectURISyntax(redirectURI); err != nil {
		return err
	}
	allowed := client.GetOAuthRedirectURIs()
	if len(allowed) == 0 {
		return nil
	}
	for _, u := range allowed {
		if u == redirectURI {
			return nil
		}
	}
	return fmt.Errorf("redirect_uri is not in the client's allowed redirect URI list")
}

func normalizeRedirectURIs(in []string) ([]string, error) {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if err := ValidateOAuthRedirectURISyntax(trimmed); err != nil {
			return nil, fmt.Errorf("invalid redirect URI %q: %w: %w", trimmed, err, apierrors.ErrInvalidInput)
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out, nil
}

// OAuthClientSecretSummary describes one active OAuth 2.1 client_secret entry without exposing plaintext.
type OAuthClientSecretSummary struct {
	ID            uint       `json:"id"`
	Label         string     `json:"label,omitempty"`
	SecretPreview string     `json:"secret_preview"`
	CreatedAt     time.Time  `json:"created_at"`
	LastUsedAt    *time.Time `json:"last_used_at,omitempty"`
}

func toOAuthClientSecretSummary(s model.OAuthClientSecret) OAuthClientSecretSummary {
	var lastUsed *time.Time
	if s.LastUsedAt != nil {
		t := s.LastUsedAt.UTC()
		lastUsed = &t
	}
	return OAuthClientSecretSummary{
		ID:            s.ID,
		Label:         s.Label,
		SecretPreview: s.SecretPreview,
		CreatedAt:     s.CreatedAt.UTC(),
		LastUsedAt:    lastUsed,
	}
}

func insertClientOAuthSecret(
	tx *gorm.DB, client *model.McpClient, label string,
) (model.OAuthClientSecret, string, error) {
	rawSecret, err := randomOAuthHex(oauthClientSecretPrefix, 24)
	if err != nil {
		return model.OAuthClientSecret{}, "", fmt.Errorf("failed to generate OAuth client_secret: %w", err)
	}
	rec := model.OAuthClientSecret{
		ClientName:    client.Name,
		OAuthClientID: client.OAuthClientID,
		Label:         truncateOAuthMeta(label, 128),
		SecretHash:    sha256Hex(rawSecret),
		SecretPreview: maskOAuthSecret(rawSecret),
	}
	if err := tx.Create(&rec).Error; err != nil {
		return model.OAuthClientSecret{}, "", err
	}
	return rec, rawSecret, nil
}

func loadClientByNameTx(tx *gorm.DB, name string) (model.McpClient, error) {
	var client model.McpClient
	if err := tx.Where("name = ?", name).First(&client).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return model.McpClient{}, fmt.Errorf("client not found: %w", apierrors.ErrNotFound)
		}
		return model.McpClient{}, err
	}
	return client, nil
}

// ProvisionClientOAuth enables OAuth 2.1 on an MCP client, optionally updates its redirect URI
// allow-list (when redirectURIs != nil), and optionally rotates its OAuth client_secret
// (replacing all secrets and revoking grants atomically).
func (m *McpClientService) ProvisionClientOAuth(
	name string, redirectURIs *[]string, rotateSecret bool,
) (*model.McpClient, string, error) {
	var encodedURIs []byte
	if redirectURIs != nil {
		normalizedURIs, err := normalizeRedirectURIs(*redirectURIs)
		if err != nil {
			return nil, "", err
		}
		encodedURIs, err = json.Marshal(normalizedURIs)
		if err != nil {
			return nil, "", fmt.Errorf("failed to encode redirect URIs: %w", err)
		}
	}

	var client model.McpClient
	var rawSecret string
	err := m.db.Transaction(func(tx *gorm.DB) error {
		var err error
		client, err = loadClientByNameTx(tx, name)
		if err != nil {
			return err
		}

		if redirectURIs != nil {
			client.OAuthRedirectURIs = encodedURIs
		} else if len(client.OAuthRedirectURIs) == 0 {
			client.OAuthRedirectURIs = []byte("[]")
		}

		wasEnabled := client.IsOAuthEnabled()
		if !wasEnabled {
			clientID, err := randomOAuthHex(oauthClientIDPrefix, 12)
			if err != nil {
				return fmt.Errorf("failed to generate OAuth client_id: %w", err)
			}
			client.OAuthClientID = clientID
		}

		if !wasEnabled || rotateSecret {
			if rotateSecret {
				if err := tx.Where("client_name = ?", name).Delete(&model.OAuthClientSecret{}).Error; err != nil {
					return err
				}
			}
			rec, secret, err := insertClientOAuthSecret(tx, &client, "Default")
			if err != nil {
				return err
			}
			rawSecret = secret
			client.OAuthClientSecretHash = rec.SecretHash
			client.OAuthSecretPreview = rec.SecretPreview
		}

		if err := tx.Save(&client).Error; err != nil {
			return err
		}
		if rotateSecret {
			_, err = revokeClientOAuthTokensTx(tx, name, time.Now())
			return err
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return &client, rawSecret, nil
}

// CreateClientOAuthSecret adds a new OAuth 2.1 client_secret to an MCP client without revoking
// existing secrets or active grants (enabling zero-downtime multi-connector setup).
func (m *McpClientService) CreateClientOAuthSecret(
	name, label string,
) (*model.McpClient, OAuthClientSecretSummary, string, error) {
	var client model.McpClient
	var summary OAuthClientSecretSummary
	var rawSecret string

	err := m.db.Transaction(func(tx *gorm.DB) error {
		var err error
		client, err = loadClientByNameTx(tx, name)
		if err != nil {
			return err
		}

		if !client.IsOAuthEnabled() {
			clientID, err := randomOAuthHex(oauthClientIDPrefix, 12)
			if err != nil {
				return fmt.Errorf("failed to generate OAuth client_id: %w", err)
			}
			client.OAuthClientID = clientID
			if len(client.OAuthRedirectURIs) == 0 {
				client.OAuthRedirectURIs = []byte("[]")
			}
		}

		rec, secret, err := insertClientOAuthSecret(tx, &client, label)
		if err != nil {
			return err
		}
		rawSecret = secret
		summary = toOAuthClientSecretSummary(rec)
		client.OAuthClientSecretHash = rec.SecretHash
		client.OAuthSecretPreview = rec.SecretPreview
		return tx.Save(&client).Error
	})
	if err != nil {
		return nil, OAuthClientSecretSummary{}, "", err
	}
	return &client, summary, rawSecret, nil
}

// DeleteClientOAuthSecret deletes a single OAuth 2.1 client_secret by ID without affecting other secrets.
func (m *McpClientService) DeleteClientOAuthSecret(name string, secretID uint) (*model.McpClient, error) {
	var client model.McpClient
	err := m.db.Transaction(func(tx *gorm.DB) error {
		var err error
		client, err = loadClientByNameTx(tx, name)
		if err != nil {
			return err
		}

		var secret model.OAuthClientSecret
		if err := tx.Where("id = ? AND client_name = ?", secretID, name).First(&secret).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return fmt.Errorf("OAuth client secret not found: %w", apierrors.ErrNotFound)
			}
			return err
		}
		if err := tx.Delete(&secret).Error; err != nil {
			return err
		}

		var latest model.OAuthClientSecret
		if err := tx.Where("client_name = ?", name).Order("id DESC").First(&latest).Error; err == nil {
			client.OAuthClientSecretHash = latest.SecretHash
			client.OAuthSecretPreview = latest.SecretPreview
		} else {
			client.OAuthClientSecretHash = ""
			client.OAuthSecretPreview = ""
		}
		return tx.Model(&model.McpClient{}).Where("name = ?", name).Updates(map[string]any{
			"o_auth_client_secret_hash": client.OAuthClientSecretHash,
			"o_auth_secret_preview":     client.OAuthSecretPreview,
		}).Error
	})
	if err != nil {
		return nil, err
	}
	return &client, nil
}

// ListClientOAuthSecrets returns all active OAuth client secrets for a single MCP client (newest first).
func (m *McpClientService) ListClientOAuthSecrets(client *model.McpClient) []OAuthClientSecretSummary {
	if client == nil || !client.IsOAuthEnabled() {
		return []OAuthClientSecretSummary{}
	}
	var rows []model.OAuthClientSecret
	_ = m.db.Where("client_name = ?", client.Name).Order("id DESC").Find(&rows).Error
	out := make([]OAuthClientSecretSummary, 0, len(rows))
	for _, r := range rows {
		out = append(out, toOAuthClientSecretSummary(r))
	}
	return out
}

// ListOAuthSecretsByClient returns all active OAuth client secrets grouped by client name (newest first).
func (m *McpClientService) ListOAuthSecretsByClient() map[string][]OAuthClientSecretSummary {
	grouped := make(map[string][]OAuthClientSecretSummary)
	var rows []model.OAuthClientSecret
	_ = m.db.Order("id DESC").Find(&rows).Error
	for _, r := range rows {
		grouped[r.ClientName] = append(grouped[r.ClientName], toOAuthClientSecretSummary(r))
	}
	return grouped
}

// DisableClientOAuth removes OAuth 2.1 credentials from a client and revokes all its OAuth tokens, secrets & codes.
func (m *McpClientService) DisableClientOAuth(name string) (*model.McpClient, error) {
	var client model.McpClient
	err := m.db.Transaction(func(tx *gorm.DB) error {
		var err error
		client, err = loadClientByNameTx(tx, name)
		if err != nil {
			return err
		}

		if err := tx.Where("client_name = ?", name).Delete(&model.OAuthClientSecret{}).Error; err != nil {
			return err
		}
		if err := tx.Model(&model.McpClient{}).Where("name = ?", name).Updates(map[string]any{
			"o_auth_client_id":          "",
			"o_auth_client_secret_hash": "",
			"o_auth_secret_preview":     "",
			"o_auth_redirect_uris":      []byte("[]"),
		}).Error; err != nil {
			return err
		}
		_, err = revokeClientOAuthTokensTx(tx, name, time.Now())
		return err
	})
	if err != nil {
		return nil, err
	}
	client.OAuthClientID = ""
	client.OAuthClientSecretHash = ""
	client.OAuthSecretPreview = ""
	client.OAuthRedirectURIs = []byte("[]")
	return &client, nil
}

// GetClientByOAuthClientID fetches an MCP client by its provisioned OAuth client_id.
func (m *McpClientService) GetClientByOAuthClientID(clientID string) (*model.McpClient, error) {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return nil, newOAuthError(401, "invalid_client", "missing client_id")
	}
	var client model.McpClient
	if err := m.db.Where("o_auth_client_id = ?", clientID).First(&client).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, newOAuthError(401, "invalid_client", "unknown OAuth client_id")
		}
		return nil, err
	}
	if !client.IsOAuthEnabled() {
		return nil, newOAuthError(401, "invalid_client", "OAuth is not enabled for this client")
	}
	return &client, nil
}

// VerifyOAuthClientCredentials validates client_id and client_secret in constant time
// against all active OAuthClientSecret records belonging to that client.
func (m *McpClientService) VerifyOAuthClientCredentials(clientID, clientSecret string) (*model.McpClient, error) {
	client, err := m.GetClientByOAuthClientID(clientID)
	if err != nil {
		return nil, err
	}
	if clientSecret == "" {
		return nil, newOAuthError(401, "invalid_client", "missing client_secret")
	}

	var secrets []model.OAuthClientSecret
	if err := m.db.Where("o_auth_client_id = ?", client.OAuthClientID).Find(&secrets).Error; err != nil {
		return nil, err
	}

	gotHash := []byte(sha256Hex(clientSecret))
	var matched *model.OAuthClientSecret
	for i := range secrets {
		if subtle.ConstantTimeCompare(gotHash, []byte(secrets[i].SecretHash)) == 1 {
			matched = &secrets[i]
		}
	}
	if matched == nil {
		return nil, newOAuthError(401, "invalid_client", "invalid client credentials")
	}

	now := time.Now()
	if matched.LastUsedAt == nil || now.Sub(*matched.LastUsedAt) >= time.Minute {
		_ = m.db.Model(&model.OAuthClientSecret{}).Where("id = ?", matched.ID).Update("last_used_at", now).Error
	}
	return client, nil
}
