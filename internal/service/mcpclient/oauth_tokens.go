package mcpclient

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mcpjungle/mcpjungle/internal/model"
	"github.com/mcpjungle/mcpjungle/pkg/apierrors"
	"gorm.io/gorm"
)

// CreateOAuthCodeInput contains validated parameters for issuing an OAuth 2.1 authorization code.
type CreateOAuthCodeInput struct {
	Client              *model.McpClient
	RedirectURI         string
	Scope               string
	Resource            string
	CodeChallenge       string
	CodeChallengeMethod string
}

// ExchangeOAuthCodeInput carries the parameters of a grant_type=authorization_code token request.
type ExchangeOAuthCodeInput struct {
	ClientID     string
	ClientSecret string
	Code         string
	RedirectURI  string
	CodeVerifier string
	Resource     string
	ClientIP     string
	UserAgent    string
}

// RefreshOAuthTokenInput carries the parameters of a grant_type=refresh_token token request.
type RefreshOAuthTokenInput struct {
	ClientID     string
	ClientSecret string
	RefreshToken string
	Resource     string
	ClientIP     string
	UserAgent    string
}

// IssuedOAuthTokenPair holds the plaintext access and refresh tokens returned once by POST /oauth/token.
type IssuedOAuthTokenPair struct {
	AccessToken  string
	RefreshToken string
	TokenType    string
	ExpiresIn    int64
	Scope        string
}

var errConcurrentRefreshRotation = errors.New("concurrent refresh token rotation")

func verifyPKCES256(codeVerifier, codeChallenge string) bool {
	if len(codeVerifier) < 43 || len(codeVerifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(codeChallenge)) == 1
}

// CreateOAuthAuthorizationCode creates a short-lived, single-use authorization code bound to PKCE S256.
func (m *McpClientService) CreateOAuthAuthorizationCode(in CreateOAuthCodeInput) (string, error) {
	if in.Client == nil || !in.Client.IsOAuthEnabled() {
		return "", newOAuthError(400, "invalid_client", "OAuth is not enabled for this client")
	}
	if err := ValidateOAuthRedirectURI(in.Client, in.RedirectURI); err != nil {
		return "", newOAuthError(400, "invalid_request", err.Error())
	}
	if strings.TrimSpace(in.CodeChallenge) == "" {
		return "", newOAuthError(400, "invalid_request", "code_challenge is required (PKCE S256)")
	}
	if in.CodeChallengeMethod != "S256" {
		return "", newOAuthError(400, "invalid_request", "code_challenge_method must be S256")
	}

	rawCode, err := randomOAuthHex(oauthAuthCodePrefix, 24)
	if err != nil {
		return "", fmt.Errorf("failed to generate authorization code: %w", err)
	}

	scope := strings.TrimSpace(in.Scope)
	if scope == "" {
		scope = "mcp"
	}
	now := time.Now()
	rec := model.OAuthAuthorizationCode{
		CodeHash:            sha256Hex(rawCode),
		ClientName:          in.Client.Name,
		OAuthClientID:       in.Client.OAuthClientID,
		RedirectURI:         in.RedirectURI,
		Scope:               scope,
		Resource:            strings.TrimSpace(in.Resource),
		CodeChallenge:       strings.TrimSpace(in.CodeChallenge),
		CodeChallengeMethod: "S256",
		ExpiresAt:           now.Add(OAuthAuthCodeTTL),
	}
	if err := m.db.Create(&rec).Error; err != nil {
		return "", err
	}

	_ = m.db.Where("expires_at < ?", now.Add(-time.Hour)).Delete(&model.OAuthAuthorizationCode{}).Error
	return rawCode, nil
}

func pruneExpiredOAuthTokens(tx *gorm.DB, now time.Time) {
	// Keep rotated tokens until refresh_expires_at + 24h so replay detection stays active for the full refresh TTL.
	_ = tx.Where("refresh_expires_at < ?", now.Add(-24*time.Hour)).Delete(&model.OAuthToken{}).Error
}

func issueTokenRowTx(
	tx *gorm.DB,
	client *model.McpClient,
	familyID, scope, resource string,
	grantCreatedAt time.Time,
	clientIP, userAgent string,
) (*IssuedOAuthTokenPair, error) {
	accessToken, err := randomOAuthHex(oauthAccessTokenPrefix, 24)
	if err != nil {
		return nil, err
	}
	refreshToken, err := randomOAuthHex(oauthRefreshTokenPrefix, 24)
	if err != nil {
		return nil, err
	}
	if familyID == "" {
		familyID, err = randomOAuthHex("fam_", 12)
		if err != nil {
			return nil, err
		}
	}
	if scope == "" {
		scope = "mcp"
	}

	now := time.Now()
	if grantCreatedAt.IsZero() {
		grantCreatedAt = now
	}
	accessTTL := ResolveOAuthAccessTokenTTL()
	row := model.OAuthToken{
		FamilyID:         familyID,
		ClientName:       client.Name,
		OAuthClientID:    client.OAuthClientID,
		AccessTokenHash:  sha256Hex(accessToken),
		RefreshTokenHash: sha256Hex(refreshToken),
		Scope:            scope,
		Resource:         resource,
		ClientIP:         truncateOAuthMeta(clientIP, 64),
		UserAgent:        truncateOAuthMeta(userAgent, 256),
		GrantCreatedAt:   grantCreatedAt,
		AccessExpiresAt:  now.Add(accessTTL),
		RefreshExpiresAt: now.Add(OAuthRefreshTokenTTL),
	}
	if err := tx.Create(&row).Error; err != nil {
		return nil, err
	}
	pruneExpiredOAuthTokens(tx, now)
	return &IssuedOAuthTokenPair{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(accessTTL.Seconds()),
		Scope:        scope,
	}, nil
}

// ExchangeOAuthAuthorizationCode verifies client credentials, PKCE S256, redirect_uri, and single-use code,
// then issues a fresh OAuth 2.1 access + refresh token pair atomically.
func (m *McpClientService) ExchangeOAuthAuthorizationCode(in ExchangeOAuthCodeInput) (*IssuedOAuthTokenPair, error) {
	client, err := m.VerifyOAuthClientCredentials(in.ClientID, in.ClientSecret)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Code) == "" {
		return nil, newOAuthError(400, "invalid_request", "missing authorization code")
	}
	if strings.TrimSpace(in.CodeVerifier) == "" {
		return nil, newOAuthError(400, "invalid_request", "missing PKCE code_verifier")
	}

	var pair *IssuedOAuthTokenPair
	err = m.db.Transaction(func(tx *gorm.DB) error {
		var codeRec model.OAuthAuthorizationCode
		if err := tx.Where("code_hash = ?", sha256Hex(in.Code)).First(&codeRec).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return newOAuthError(400, "invalid_grant", "invalid authorization code")
			}
			return err
		}

		now := time.Now()
		if codeRec.OAuthClientID != client.OAuthClientID {
			return newOAuthError(400, "invalid_grant", "authorization code was not issued to this client")
		}
		if codeRec.RedirectURI != in.RedirectURI {
			return newOAuthError(400, "invalid_grant", "redirect_uri does not match authorization request")
		}
		if codeRec.ConsumedAt != nil {
			return newOAuthError(400, "invalid_grant", "authorization code has already been used")
		}
		if !now.Before(codeRec.ExpiresAt) {
			return newOAuthError(400, "invalid_grant", "authorization code has expired")
		}
		if !verifyPKCES256(in.CodeVerifier, codeRec.CodeChallenge) {
			return newOAuthError(400, "invalid_grant", "PKCE code_verifier verification failed")
		}
		reqResource := strings.TrimSpace(in.Resource)
		if codeRec.Resource != "" && reqResource != "" && codeRec.Resource != reqResource {
			return newOAuthError(400, "invalid_grant", "resource indicator mismatch")
		}

		res := tx.Model(&model.OAuthAuthorizationCode{}).
			Where("id = ? AND consumed_at IS NULL", codeRec.ID).
			Update("consumed_at", now)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return newOAuthError(400, "invalid_grant", "authorization code has already been used")
		}

		resource := codeRec.Resource
		if resource == "" {
			resource = reqResource
		}
		issued, err := issueTokenRowTx(tx, client, "", codeRec.Scope, resource, now, in.ClientIP, in.UserAgent)
		if err != nil {
			return err
		}
		pair = issued
		return nil
	})
	if err != nil {
		return nil, err
	}
	return pair, nil
}

// RefreshOAuthToken rotates an OAuth 2.1 refresh token atomically. Replaying an already-rotated
// or revoked refresh token immediately revokes the entire token family.
func (m *McpClientService) RefreshOAuthToken(in RefreshOAuthTokenInput) (*IssuedOAuthTokenPair, error) {
	client, err := m.VerifyOAuthClientCredentials(in.ClientID, in.ClientSecret)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.RefreshToken) == "" {
		return nil, newOAuthError(400, "invalid_request", "missing refresh_token")
	}

	var tok model.OAuthToken
	if err := m.db.Where("refresh_token_hash = ?", sha256Hex(in.RefreshToken)).First(&tok).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, newOAuthError(400, "invalid_grant", "invalid refresh_token")
		}
		return nil, err
	}
	if tok.OAuthClientID != client.OAuthClientID {
		return nil, newOAuthError(400, "invalid_grant", "refresh_token does not belong to this client")
	}

	now := time.Now()
	if tok.RotatedAt != nil || tok.RevokedAt != nil {
		_ = m.db.Model(&model.OAuthToken{}).
			Where("family_id = ? AND revoked_at IS NULL", tok.FamilyID).
			Update("revoked_at", now).Error
		return nil, newOAuthError(400, "invalid_grant", "refresh_token has been revoked or rotated")
	}
	if !now.Before(tok.RefreshExpiresAt) {
		return nil, newOAuthError(400, "invalid_grant", "refresh_token has expired")
	}

	reqResource := strings.TrimSpace(in.Resource)
	if tok.Resource != "" && reqResource != "" && tok.Resource != reqResource {
		return nil, newOAuthError(400, "invalid_grant", "resource indicator mismatch")
	}

	effResource := tok.Resource
	if effResource == "" {
		effResource = reqResource
	}
	grantCreatedAt := tok.GrantCreatedAt
	if grantCreatedAt.IsZero() {
		grantCreatedAt = tok.CreatedAt
	}
	effIP := strings.TrimSpace(in.ClientIP)
	if effIP == "" {
		effIP = tok.ClientIP
	}
	effUA := strings.TrimSpace(in.UserAgent)
	if effUA == "" {
		effUA = tok.UserAgent
	}

	graceDeadline := now.Add(OAuthRotationGracePeriod)
	if tok.AccessExpiresAt.Before(graceDeadline) {
		graceDeadline = tok.AccessExpiresAt
	}

	var pair *IssuedOAuthTokenPair
	err = m.db.Transaction(func(tx *gorm.DB) error {
		// Mark rotated_at immediately so replaying the old refresh token still revokes the family,
		// while keeping the old access token valid until graceDeadline to avoid 401 races on in-flight requests.
		res := tx.Model(&model.OAuthToken{}).
			Where("id = ? AND rotated_at IS NULL AND revoked_at IS NULL", tok.ID).
			Updates(map[string]any{
				"rotated_at":        now,
				"access_expires_at": graceDeadline,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return errConcurrentRefreshRotation
		}
		issued, err := issueTokenRowTx(tx, client, tok.FamilyID, tok.Scope, effResource, grantCreatedAt, effIP, effUA)
		if err != nil {
			return err
		}
		pair = issued
		return nil
	})
	if errors.Is(err, errConcurrentRefreshRotation) {
		_ = m.db.Model(&model.OAuthToken{}).
			Where("family_id = ? AND revoked_at IS NULL", tok.FamilyID).
			Update("revoked_at", now).Error
		return nil, newOAuthError(400, "invalid_grant", "refresh_token was concurrently rotated")
	}
	if err != nil {
		return nil, err
	}
	return pair, nil
}

// RevokeOAuthToken revokes an access or refresh token belonging to the authenticated OAuth client (RFC 7009).
func (m *McpClientService) RevokeOAuthToken(clientID, clientSecret, rawToken string) error {
	client, err := m.VerifyOAuthClientCredentials(clientID, clientSecret)
	if err != nil {
		return err
	}
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil
	}

	hash := sha256Hex(rawToken)
	now := time.Now()

	var tok model.OAuthToken
	if err := m.db.Where("o_auth_client_id = ? AND refresh_token_hash = ?", client.OAuthClientID, hash).First(&tok).Error; err == nil {
		return m.db.Model(&model.OAuthToken{}).
			Where("family_id = ? AND revoked_at IS NULL", tok.FamilyID).
			Update("revoked_at", now).Error
	}
	if err := m.db.Where("o_auth_client_id = ? AND access_token_hash = ?", client.OAuthClientID, hash).First(&tok).Error; err == nil {
		return m.db.Model(&model.OAuthToken{}).
			Where("id = ? AND revoked_at IS NULL", tok.ID).
			Update("revoked_at", now).Error
	}
	// RFC 7009 §2.2: unknown tokens MUST NOT return an error.
	return nil
}

// GetClientByBearerToken authenticates an inbound MCP Bearer token against either
// a static McpClient.AccessToken or an active OAuth 2.1 access token.
func (m *McpClientService) GetClientByBearerToken(token string) (*model.McpClient, error) {
	client, _, err := m.GetClientByBearerTokenWithMeta(token, "", "")
	return client, err
}

// GetClientByBearerTokenWithMeta authenticates an inbound MCP Bearer token and returns
// (client, boundResource, err), updating last_used_at/IP/User-Agent for OAuth tokens (throttled to 1/min).
func (m *McpClientService) GetClientByBearerTokenWithMeta(token, clientIP, userAgent string) (*model.McpClient, string, error) {
	if token == "" {
		return nil, "", fmt.Errorf("missing token: %w", apierrors.ErrNotFound)
	}
	if client, err := m.GetClientByToken(token); err == nil {
		return client, "", nil
	}

	now := time.Now()
	var tok model.OAuthToken
	if err := m.db.Where(
		"access_token_hash = ? AND revoked_at IS NULL AND access_expires_at > ?",
		sha256Hex(token), now,
	).First(&tok).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, "", fmt.Errorf("client token not found or expired: %w", apierrors.ErrNotFound)
		}
		return nil, "", err
	}

	client, err := loadClientByNameTx(m.db, tok.ClientName)
	if err != nil {
		return nil, "", err
	}
	if !client.IsOAuthEnabled() {
		return nil, "", fmt.Errorf("OAuth is disabled for client: %w", apierrors.ErrNotFound)
	}

	ipTrimmed := truncateOAuthMeta(clientIP, 64)
	uaTrimmed := truncateOAuthMeta(userAgent, 256)
	needTouch := tok.LastUsedAt == nil || now.Sub(*tok.LastUsedAt) >= time.Minute ||
		(ipTrimmed != "" && tok.ClientIP == "") || (uaTrimmed != "" && tok.UserAgent == "")
	if needTouch {
		updates := map[string]any{"last_used_at": now}
		if ipTrimmed != "" {
			updates["client_ip"] = ipTrimmed
		}
		if uaTrimmed != "" {
			updates["user_agent"] = uaTrimmed
		}
		_ = m.db.Model(&model.OAuthToken{}).Where("id = ?", tok.ID).Updates(updates).Error
	}
	return &client, tok.Resource, nil
}
