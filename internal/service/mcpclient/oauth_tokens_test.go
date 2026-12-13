package mcpclient

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"github.com/mcpjungle/mcpjungle/internal/model"
	"github.com/mcpjungle/mcpjungle/pkg/testhelpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setupOAuthTokenTestService(t *testing.T) (*McpClientService, *model.McpClient, string, string) {
	t.Helper()
	setup := testhelpers.SetupTestDB(t)
	t.Cleanup(setup.Cleanup)

	require.NoError(t, setup.DB.AutoMigrate(
		&model.OAuthClientSecret{},
		&model.OAuthAuthorizationCode{},
		&model.OAuthToken{},
	))

	svc := NewMCPClientService(setup.DB)
	_, err := svc.CreateClient(model.McpClient{
		Name:        "oauth-grace-client",
		Description: "OAuth rotation grace test client",
	})
	require.NoError(t, err)

	redirectURI := "https://oauth-redirect.googleusercontent.com/r/grace-test"
	uris := []string{redirectURI}
	client, secret, err := svc.ProvisionClientOAuth("oauth-grace-client", &uris, false)
	require.NoError(t, err)
	return svc, client, secret, redirectURI
}

func issueTestOAuthPair(t *testing.T, svc *McpClientService, client *model.McpClient, secret, redirectURI string) *IssuedOAuthTokenPair {
	t.Helper()
	verifier := "grace_test_verifier_0123456789_abcdefghijklmnopqrstuvwxyz"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	code, err := svc.CreateOAuthAuthorizationCode(CreateOAuthCodeInput{
		Client:              client,
		RedirectURI:         redirectURI,
		Scope:               "mcp",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
	})
	require.NoError(t, err)

	pair, err := svc.ExchangeOAuthAuthorizationCode(ExchangeOAuthCodeInput{
		ClientID:     client.OAuthClientID,
		ClientSecret: secret,
		Code:         code,
		RedirectURI:  redirectURI,
		CodeVerifier: verifier,
	})
	require.NoError(t, err)
	return pair
}

func TestResolveOAuthAccessTokenTTL(t *testing.T) {
	cases := []struct {
		name string
		env  string
		want time.Duration
	}{
		{name: "unset defaults to 24h", env: "", want: 24 * time.Hour},
		{name: "go duration hours", env: "2h", want: 2 * time.Hour},
		{name: "go duration minutes", env: "45m", want: 45 * time.Minute},
		{name: "day shorthand lowercase", env: "7d", want: 7 * 24 * time.Hour},
		{name: "day shorthand uppercase with spaces", env: " 3D ", want: 3 * 24 * time.Hour},
		{name: "invalid string falls back", env: "invalid", want: 24 * time.Hour},
		{name: "zero duration falls back", env: "0s", want: 24 * time.Hour},
		{name: "negative duration falls back", env: "-1h", want: 24 * time.Hour},
		{name: "zero days falls back", env: "0d", want: 24 * time.Hour},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(OAuthAccessTokenTTLEnvVar, tc.env)
			assert.Equal(t, tc.want, ResolveOAuthAccessTokenTTL())
		})
	}
}

func TestRefreshOAuthToken_GracePeriodAndReplayRevocation(t *testing.T) {
	t.Setenv(OAuthAccessTokenTTLEnvVar, "")
	svc, client, secret, redirectURI := setupOAuthTokenTestService(t)

	initial := issueTestOAuthPair(t, svc, client, secret, redirectURI)
	assert.Equal(t, int64((24 * time.Hour).Seconds()), initial.ExpiresIn)

	rotated, err := svc.RefreshOAuthToken(RefreshOAuthTokenInput{
		ClientID:     client.OAuthClientID,
		ClientSecret: secret,
		RefreshToken: initial.RefreshToken,
	})
	require.NoError(t, err)
	require.NotEqual(t, initial.AccessToken, rotated.AccessToken)
	assert.Equal(t, int64((24 * time.Hour).Seconds()), rotated.ExpiresIn)

	// Old access token stays valid during the 2-minute rotation grace period (prevents in-flight 401 races).
	cOld, _, err := svc.GetClientByBearerTokenWithMeta(initial.AccessToken, "10.0.0.1", "test-ua")
	require.NoError(t, err)
	assert.Equal(t, client.Name, cOld.Name)

	// New access token is immediately valid.
	cNew, _, err := svc.GetClientByBearerTokenWithMeta(rotated.AccessToken, "10.0.0.2", "test-ua")
	require.NoError(t, err)
	assert.Equal(t, client.Name, cNew.Name)

	// Rotated row is marked rotated_at (not revoked_at) with expiry capped to <= now + OAuthRotationGracePeriod.
	var oldRow model.OAuthToken
	require.NoError(t, svc.db.Where("access_token_hash = ?", sha256Hex(initial.AccessToken)).First(&oldRow).Error)
	require.NotNil(t, oldRow.RotatedAt)
	assert.Nil(t, oldRow.RevokedAt)
	assert.LessOrEqual(t, oldRow.AccessExpiresAt.Sub(*oldRow.RotatedAt), OAuthRotationGracePeriod+time.Second)

	// Active grant listings and counts must still show exactly 1 grant for the family.
	grants, err := svc.ListActiveOAuthGrants(client.Name)
	require.NoError(t, err)
	require.Len(t, grants, 1)
	counts := svc.CountActiveOAuthTokensByClient()
	assert.Equal(t, int64(1), counts[client.Name])

	// Once the grace deadline passes, the old access token is rejected while the new token stays valid.
	require.NoError(t, svc.db.Model(&model.OAuthToken{}).
		Where("id = ?", oldRow.ID).
		Update("access_expires_at", time.Now().Add(-time.Second)).Error)
	_, _, err = svc.GetClientByBearerTokenWithMeta(initial.AccessToken, "10.0.0.1", "test-ua")
	require.Error(t, err)
	_, _, err = svc.GetClientByBearerTokenWithMeta(rotated.AccessToken, "10.0.0.2", "test-ua")
	require.NoError(t, err)

	// Replaying the rotated refresh token must still revoke the entire family (including the active rotated token).
	_, err = svc.RefreshOAuthToken(RefreshOAuthTokenInput{
		ClientID:     client.OAuthClientID,
		ClientSecret: secret,
		RefreshToken: initial.RefreshToken,
	})
	require.Error(t, err)
	_, _, err = svc.GetClientByBearerTokenWithMeta(rotated.AccessToken, "10.0.0.2", "test-ua")
	require.Error(t, err)
}

func TestRefreshOAuthToken_DoesNotExtendExpiredAccessTokenAndManualRevokeKillsGrace(t *testing.T) {
	t.Setenv(OAuthAccessTokenTTLEnvVar, "2h")
	svc, client, secret, redirectURI := setupOAuthTokenTestService(t)

	// Case 1: Refreshing after access token already expired must NOT resurrect it into a grace window.
	p1 := issueTestOAuthPair(t, svc, client, secret, redirectURI)
	assert.Equal(t, int64((2 * time.Hour).Seconds()), p1.ExpiresIn)

	expiredAt := time.Now().Add(-5 * time.Minute)
	require.NoError(t, svc.db.Model(&model.OAuthToken{}).
		Where("access_token_hash = ?", sha256Hex(p1.AccessToken)).
		Update("access_expires_at", expiredAt).Error)

	p2, err := svc.RefreshOAuthToken(RefreshOAuthTokenInput{
		ClientID:     client.OAuthClientID,
		ClientSecret: secret,
		RefreshToken: p1.RefreshToken,
	})
	require.NoError(t, err)
	_, _, err = svc.GetClientByBearerTokenWithMeta(p1.AccessToken, "", "")
	require.Error(t, err)

	// Case 2: Manual family revocation immediately revokes both active and grace-period rotated access tokens.
	p3, err := svc.RefreshOAuthToken(RefreshOAuthTokenInput{
		ClientID:     client.OAuthClientID,
		ClientSecret: secret,
		RefreshToken: p2.RefreshToken,
	})
	require.NoError(t, err)
	_, _, err = svc.GetClientByBearerTokenWithMeta(p2.AccessToken, "", "")
	require.NoError(t, err)

	grants, err := svc.ListActiveOAuthGrants(client.Name)
	require.NoError(t, err)
	require.Len(t, grants, 1)

	_, err = svc.RevokeOAuthGrantFamily(client.Name, grants[0].FamilyID)
	require.NoError(t, err)

	_, _, err = svc.GetClientByBearerTokenWithMeta(p2.AccessToken, "", "")
	require.Error(t, err)
	_, _, err = svc.GetClientByBearerTokenWithMeta(p3.AccessToken, "", "")
	require.Error(t, err)
}
