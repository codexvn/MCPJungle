package model

import "time"

// OAuthClientSecret stores a SHA-256 hash of an OAuth 2.1 client_secret belonging to an MCP client.
// Multiple secrets can coexist under the same OAuthClientID so operators can provision new connectors
// or rotate credentials without revoking existing sessions.
type OAuthClientSecret struct {
	ID uint `gorm:"primaryKey"`

	ClientName    string `gorm:"index;not null"`
	OAuthClientID string `gorm:"index;not null"`
	Label         string `gorm:"type:varchar(128)"`
	SecretHash    string `gorm:"uniqueIndex;not null"`
	SecretPreview string `gorm:"not null"`

	LastUsedAt *time.Time
	CreatedAt  time.Time
}

// OAuthAuthorizationCode stores a short-lived, single-use OAuth 2.1 authorization code
// bound to a PKCE S256 challenge and an exact redirect_uri. Only the SHA-256 hash of
// the code is persisted.
type OAuthAuthorizationCode struct {
	ID uint `gorm:"primaryKey"`

	CodeHash            string `gorm:"uniqueIndex;not null"`
	ClientName          string `gorm:"index;not null"`
	OAuthClientID       string `gorm:"index;not null"`
	RedirectURI         string `gorm:"not null"`
	Scope               string
	Resource            string
	CodeChallenge       string `gorm:"not null"`
	CodeChallengeMethod string `gorm:"not null"`

	ExpiresAt  time.Time `gorm:"index;not null"`
	ConsumedAt *time.Time
	CreatedAt  time.Time
}

// OAuthToken stores SHA-256 hashes of issued OAuth 2.1 access and refresh tokens.
// Tokens sharing a FamilyID belong to the same refresh chain so replay of a rotated
// refresh token immediately revokes the entire family.
type OAuthToken struct {
	ID uint `gorm:"primaryKey"`

	FamilyID         string `gorm:"index;not null"`
	ClientName       string `gorm:"index;not null"`
	OAuthClientID    string `gorm:"index;not null"`
	AccessTokenHash  string `gorm:"uniqueIndex;not null"`
	RefreshTokenHash string `gorm:"uniqueIndex;not null"`
	Scope            string
	Resource         string
	ClientIP         string
	UserAgent        string

	GrantCreatedAt   time.Time
	LastUsedAt       *time.Time
	AccessExpiresAt  time.Time `gorm:"index;not null"`
	RefreshExpiresAt time.Time `gorm:"index;not null"`
	RotatedAt        *time.Time
	RevokedAt        *time.Time
	CreatedAt        time.Time
}
