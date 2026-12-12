// Package migrations provides database migration functionality for the MCPJungle application.
package migrations

import (
	"fmt"
	"strings"
	"time"

	"github.com/mcpjungle/mcpjungle/internal/model"
	"gorm.io/gorm"
)

// Migrate performs the database migration for the application.
func Migrate(db *gorm.DB) error {
	if err := db.AutoMigrate(&model.McpServer{}); err != nil {
		return fmt.Errorf("auto‑migration failed for McpServer model: %v", err)
	}
	if err := db.AutoMigrate(&model.Tool{}); err != nil {
		return fmt.Errorf("auto‑migration failed for Tool model: %v", err)
	}
	if err := db.AutoMigrate(&model.ServerConfig{}); err != nil {
		return fmt.Errorf("auto‑migration failed for ServerConfig model: %v", err)
	}
	if err := db.AutoMigrate(&model.User{}); err != nil {
		return fmt.Errorf("auto‑migration failed for User model: %v", err)
	}
	if err := db.AutoMigrate(&model.McpClient{}); err != nil {
		return fmt.Errorf("auto‑migration failed for McpClient model: %v", err)
	}
	if err := db.AutoMigrate(&model.ToolGroup{}); err != nil {
		return fmt.Errorf("auto‑migration failed for ToolGroup model: %v", err)
	}
	if err := db.AutoMigrate(&model.Prompt{}); err != nil {
		return fmt.Errorf("auto‑migration failed for Prompt model: %v", err)
	}
	if err := db.AutoMigrate(&model.Resource{}); err != nil {
		return fmt.Errorf("auto‑migration failed for Resource model: %v", err)
	}
	if err := db.AutoMigrate(&model.UpstreamOAuthPendingSession{}); err != nil {
		return fmt.Errorf("auto-migration failed for UpstreamOAuthPendingSession model: %v", err)
	}
	if err := db.AutoMigrate(&model.UpstreamOAuthToken{}); err != nil {
		return fmt.Errorf("auto-migration failed for UpstreamOAuthToken model: %v", err)
	}
	if err := db.AutoMigrate(&model.ToolCallLog{}); err != nil {
		return fmt.Errorf("auto-migration failed for ToolCallLog model: %v", err)
	}
	if err := db.AutoMigrate(&model.OAuthClientSecret{}); err != nil {
		return fmt.Errorf("auto-migration failed for OAuthClientSecret model: %v", err)
	}
	if err := db.AutoMigrate(&model.OAuthAuthorizationCode{}); err != nil {
		return fmt.Errorf("auto-migration failed for OAuthAuthorizationCode model: %v", err)
	}
	if err := db.AutoMigrate(&model.OAuthToken{}); err != nil {
		return fmt.Errorf("auto-migration failed for OAuthToken model: %v", err)
	}
	if err := backfillLegacyOAuthClientSecrets(db); err != nil {
		return fmt.Errorf("legacy OAuth client secret backfill failed: %v", err)
	}
	return nil
}

// backfillLegacyOAuthClientSecrets migrates any single-secret OAuth credentials stored on
// mcp_clients into o_auth_client_secrets once during startup migration so read paths stay lean.
func backfillLegacyOAuthClientSecrets(db *gorm.DB) error {
	var clients []model.McpClient
	if err := db.Where("o_auth_client_id <> '' AND o_auth_client_secret_hash <> ''").Find(&clients).Error; err != nil {
		return err
	}
	for _, cl := range clients {
		var count int64
		if err := db.Model(&model.OAuthClientSecret{}).
			Where("secret_hash = ?", cl.OAuthClientSecretHash).
			Count(&count).Error; err != nil {
			return err
		}
		if count > 0 {
			continue
		}
		preview := strings.TrimSpace(cl.OAuthSecretPreview)
		if preview == "" {
			preview = "••••••••"
		}
		createdAt := cl.UpdatedAt
		if createdAt.IsZero() {
			createdAt = time.Now()
		}
		if err := db.Create(&model.OAuthClientSecret{
			ClientName:    cl.Name,
			OAuthClientID: cl.OAuthClientID,
			Label:         "Default",
			SecretHash:    cl.OAuthClientSecretHash,
			SecretPreview: preview,
			CreatedAt:     createdAt,
		}).Error; err != nil {
			return err
		}
	}
	return nil
}
