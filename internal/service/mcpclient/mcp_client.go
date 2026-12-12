// Package mcpclient provides MCP client service functionality for the MCPJungle application.
package mcpclient

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/mcpjungle/mcpjungle/internal"
	"github.com/mcpjungle/mcpjungle/internal/model"
	"github.com/mcpjungle/mcpjungle/pkg/apierrors"
	"gorm.io/gorm"
)

// McpClientService provides methods to manage MCP clients in the database.
type McpClientService struct {
	db *gorm.DB
}

func NewMCPClientService(db *gorm.DB) *McpClientService {
	return &McpClientService{db: db}
}

// ListClients retrieves all MCP clients known to mcpjungle from the database
func (m *McpClientService) ListClients() ([]*model.McpClient, error) {
	var clients []*model.McpClient
	if err := m.db.Find(&clients).Error; err != nil {
		return nil, err
	}
	return clients, nil
}

// CreateClient creates a new MCP client in the database.
// It also generates a new access token for the client.
func (m *McpClientService) CreateClient(client model.McpClient) (*model.McpClient, error) {
	if client.AccessToken != "" {
		// user has supplied a custom access token, validate it
		if err := internal.ValidateAccessToken(client.AccessToken); err != nil {
			return nil, fmt.Errorf("invalid access token: %v: %w", err, apierrors.ErrInvalidInput)
		}
		// todo: add audit log entry for custom token usage
	} else {
		// no access token is provided by user, generate a new one
		token, err := internal.GenerateAccessToken()
		if err != nil {
			return nil, fmt.Errorf("failed to generate access token: %w", err)
		}
		client.AccessToken = token
	}

	// Initialize AllowList with empty array if not provided
	if client.AllowList == nil {
		client.AllowList = []byte("[]")
	}

	if err := m.db.Create(&client).Error; err != nil {
		return nil, err
	}
	return &client, nil
}

// GetClientByToken retrieves an MCP client by its access token from the database.
// It returns an error if no such client is found.
func (m *McpClientService) GetClientByToken(token string) (*model.McpClient, error) {
	var client model.McpClient
	if err := m.db.Where("access_token = ?", token).First(&client).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("client not found: %w", apierrors.ErrNotFound)
		}
		return nil, err
	}
	return &client, nil
}

// DeleteClient removes an MCP client from the database and immediately revokes its access
// (both static Bearer token and any issued OAuth 2.1 authorization codes/tokens).
// It is an idempotent operation. Deleting a client that does not exist will not return an error.
func (m *McpClientService) DeleteClient(name string) error {
	return m.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("client_name = ?", name).Delete(&model.OAuthClientSecret{}).Error; err != nil {
			return err
		}
		if err := tx.Where("client_name = ?", name).Delete(&model.OAuthAuthorizationCode{}).Error; err != nil {
			return err
		}
		if err := tx.Where("client_name = ?", name).Delete(&model.OAuthToken{}).Error; err != nil {
			return err
		}
		return tx.Unscoped().Where("name = ?", name).Delete(&model.McpClient{}).Error
	})
}

// UpdateClient updates an existing MCP client's information in the database.
// Currently, it only supports updating the access token of the client.
func (m *McpClientService) UpdateClient(updatedClient model.McpClient) (*model.McpClient, error) {
	var client model.McpClient
	if err := m.db.Where("name = ?", updatedClient.Name).First(&client).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("client not found: %w", apierrors.ErrNotFound)
		}
		return nil, err
	}

	if err := internal.ValidateAccessToken(updatedClient.AccessToken); err != nil {
		return nil, fmt.Errorf("invalid access token: %v: %w", err, apierrors.ErrInvalidInput)
	}

	// Update only the access token for now
	client.AccessToken = updatedClient.AccessToken

	if err := m.db.Save(&client).Error; err != nil {
		return nil, err
	}
	return &client, nil
}

// UpdateClientConfig updates an existing MCP client's description and server allow-list.
func (m *McpClientService) UpdateClientConfig(name, description string, allowList []string) (*model.McpClient, error) {
	var client model.McpClient
	if err := m.db.Where("name = ?", name).First(&client).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("client not found: %w", apierrors.ErrNotFound)
		}
		return nil, err
	}

	if allowList == nil {
		allowList = []string{}
	}
	encoded, err := json.Marshal(allowList)
	if err != nil {
		return nil, fmt.Errorf("failed to encode allow list: %w", err)
	}

	client.Description = description
	client.AllowList = encoded

	if err := m.db.Save(&client).Error; err != nil {
		return nil, err
	}
	return &client, nil
}

// RotateClientToken generates (or applies a validated custom) access token for an existing MCP client,
// immediately revoking the previous token.
func (m *McpClientService) RotateClientToken(name, customToken string) (*model.McpClient, error) {
	var client model.McpClient
	if err := m.db.Where("name = ?", name).First(&client).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("client not found: %w", apierrors.ErrNotFound)
		}
		return nil, err
	}

	if customToken != "" {
		if err := internal.ValidateAccessToken(customToken); err != nil {
			return nil, fmt.Errorf("invalid access token: %v: %w", err, apierrors.ErrInvalidInput)
		}
		client.AccessToken = customToken
	} else {
		token, err := internal.GenerateAccessToken()
		if err != nil {
			return nil, fmt.Errorf("failed to generate access token: %w", err)
		}
		client.AccessToken = token
	}

	if err := m.db.Save(&client).Error; err != nil {
		return nil, err
	}
	return &client, nil
}
