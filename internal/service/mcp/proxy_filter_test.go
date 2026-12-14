package mcp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mcpjungle/mcpjungle/internal/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/datatypes"
)

func TestMcpProxyToolFilter(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		mode      model.ServerMode
		client    *model.McpClient
		tools     []mcp.Tool
		wantNames []string
	}{
		{
			name: "development mode returns all tools",
			mode: model.ModeDev,
			tools: []mcp.Tool{
				{Name: "time__get_current_time"},
				{Name: "deepwiki__search_wiki"},
			},
			wantNames: []string{"time__get_current_time", "deepwiki__search_wiki"},
		},
		{
			name: "enterprise mode filters unauthorized tools",
			mode: model.ModeEnterprise,
			client: &model.McpClient{
				Name:      "claude",
				AllowList: datatypes.JSON(`["time"]`),
			},
			tools: []mcp.Tool{
				{Name: "time__get_current_time"},
				{Name: "deepwiki__search_wiki"},
			},
			wantNames: []string{"time__get_current_time"},
		},
		{
			name: "enterprise mode wildcard allows all tools",
			mode: model.ModeEnterprise,
			client: &model.McpClient{
				Name:      "cursor",
				AllowList: datatypes.JSON(`["*"]`),
			},
			tools: []mcp.Tool{
				{Name: "time__get_current_time"},
				{Name: "deepwiki__search_wiki"},
			},
			wantNames: []string{"time__get_current_time", "deepwiki__search_wiki"},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.WithValue(context.Background(), "mode", tt.mode)
			if tt.client != nil {
				ctx = context.WithValue(ctx, "client", tt.client)
			}

			got := ProxyToolFilter(ctx, tt.tools)
			assert.Equal(t, tt.wantNames, toolNames(got))
		})
	}
}

func TestMcpProxyToolFilter_MissingModeInContext(t *testing.T) {
	t.Parallel()

	got := ProxyToolFilter(context.Background(), []mcp.Tool{
		{Name: "time__get_current_time"},
	})

	assert.Empty(t, got)
}

func TestMcpProxyToolFilter_InvalidModeTypeInContext(t *testing.T) {
	t.Parallel()

	ctx := context.WithValue(context.Background(), "mode", "enterprise")
	got := ProxyToolFilter(ctx, []mcp.Tool{
		{Name: "time__get_current_time"},
	})

	assert.Empty(t, got)
}

func TestMcpProxyToolFilter_EnterpriseMissingClientInContext(t *testing.T) {
	t.Parallel()

	ctx := context.WithValue(context.Background(), "mode", model.ModeEnterprise)
	got := ProxyToolFilter(ctx, []mcp.Tool{
		{Name: "time__get_current_time"},
	})

	assert.Empty(t, got)
}

func TestMcpProxyToolFilter_EnterpriseInvalidClientTypeInContext(t *testing.T) {
	t.Parallel()

	ctx := context.WithValue(context.Background(), "mode", model.ModeEnterprise)
	ctx = context.WithValue(ctx, "client", "not-a-client")
	got := ProxyToolFilter(ctx, []mcp.Tool{
		{Name: "time__get_current_time"},
	})

	assert.Empty(t, got)
}

func TestMcpProxyToolFilter_EnterpriseNilClientInContext(t *testing.T) {
	t.Parallel()

	ctx := context.WithValue(context.Background(), "mode", model.ModeEnterprise)
	var client *model.McpClient
	ctx = context.WithValue(ctx, "client", client)
	got := ProxyToolFilter(ctx, []mcp.Tool{
		{Name: "time__get_current_time"},
	})

	assert.Empty(t, got)
}

func TestMcpProxyToolFilter_EnterpriseMalformedToolNamesAreDenied(t *testing.T) {
	t.Parallel()

	ctx := context.WithValue(context.Background(), "mode", model.ModeEnterprise)
	ctx = context.WithValue(ctx, "client", &model.McpClient{
		Name:      "claude",
		AllowList: datatypes.JSON(`["time"]`),
	})

	got := ProxyToolFilter(ctx, []mcp.Tool{
		{Name: "missing_separator"},
		{Name: "time__get_current_time"},
	})

	assert.Equal(t, []string{"time__get_current_time"}, toolNames(got))
}

func toolNames(tools []mcp.Tool) []string {
	names := make([]string, len(tools))
	for i, tool := range tools {
		names[i] = tool.Name
	}
	return names
}

func TestMcpProxyToolFilter_ExplainMode(t *testing.T) {
	t.Parallel()

	boolPtr := func(v bool) *bool { return &v }
	baseTools := []mcp.Tool{
		{
			Name: "jira__get_issue",
			InputSchema: mcp.ToolInputSchema{
				Type:       "object",
				Properties: map[string]any{"key": map[string]any{"type": "string"}},
				Required:   []string{"key"},
			},
			Annotations: mcp.ToolAnnotation{ReadOnlyHint: boolPtr(true)},
		},
		{
			Name: "jira__create_issue",
			InputSchema: mcp.ToolInputSchema{
				Type: "object",
				Properties: map[string]any{
					"description": map[string]any{"type": "string", "description": "Upstream issue body"},
				},
				Required: []string{"description"},
			},
			Annotations: mcp.ToolAnnotation{ReadOnlyHint: boolPtr(false)},
		},
		{
			Name:           "raw__run_job",
			RawInputSchema: json.RawMessage(`{"type":"object","properties":{"job":{"type":"string"}},"required":["job"]}`),
		},
		{
			Name: "other__delete_item",
			InputSchema: mcp.ToolInputSchema{
				Type:       "object",
				Properties: map[string]any{"id": map[string]any{"type": "string"}},
			},
		},
	}

	// 1. explain=write injects __description on non-read-only & unannotated tools only.
	writeCtx := WithDiscoveryExplainMode(context.WithValue(context.Background(), "mode", model.ModeDev), DiscoveryExplainWrite)
	writeGot := ProxyToolFilter(writeCtx, baseTools)
	require.Len(t, writeGot, 4)

	assert.NotContains(t, writeGot[0].InputSchema.Properties, ExplainDescriptionParam)
	assert.NotContains(t, writeGot[0].InputSchema.Required, ExplainDescriptionParam)

	assert.Contains(t, writeGot[1].InputSchema.Properties, ExplainDescriptionParam)
	assert.Contains(t, writeGot[1].InputSchema.Required, ExplainDescriptionParam)
	// Upstream `description` property must remain untouched.
	assert.Equal(t, map[string]any{"type": "string", "description": "Upstream issue body"}, writeGot[1].InputSchema.Properties["description"])

	// RawInputSchema tool also receives __description.
	var rawSchema map[string]any
	require.NoError(t, json.Unmarshal(writeGot[2].RawInputSchema, &rawSchema))
	rawProps, ok := rawSchema["properties"].(map[string]any)
	require.True(t, ok)
	assert.Contains(t, rawProps, ExplainDescriptionParam)
	assert.Contains(t, rawSchema["required"], ExplainDescriptionParam)

	assert.Contains(t, writeGot[3].InputSchema.Properties, ExplainDescriptionParam)
	assert.Contains(t, writeGot[3].InputSchema.Required, ExplainDescriptionParam)

	// 2. explain=all injects __description on read-only tools too.
	allCtx := WithDiscoveryExplainMode(context.WithValue(context.Background(), "mode", model.ModeDev), DiscoveryExplainAll)
	allGot := ProxyToolFilter(allCtx, baseTools)
	require.Len(t, allGot, 4)
	assert.Contains(t, allGot[0].InputSchema.Properties, ExplainDescriptionParam)
	assert.Contains(t, allGot[0].InputSchema.Required, ExplainDescriptionParam)

	// 3. Enterprise mode still enforces allow-list alongside explain mode.
	entCtx := context.WithValue(context.Background(), "mode", model.ModeEnterprise)
	entCtx = context.WithValue(entCtx, "client", &model.McpClient{
		Name:      "claude",
		AllowList: datatypes.JSON(`["jira"]`),
	})
	entCtx = WithDiscoveryExplainMode(entCtx, DiscoveryExplainWrite)
	entGot := ProxyToolFilter(entCtx, baseTools)
	assert.Equal(t, []string{"jira__get_issue", "jira__create_issue"}, toolNames(entGot))
	assert.NotContains(t, entGot[0].InputSchema.Properties, ExplainDescriptionParam)
	assert.Contains(t, entGot[1].InputSchema.Properties, ExplainDescriptionParam)

	// 4. Original baseTools must not be mutated.
	assert.NotContains(t, baseTools[0].InputSchema.Properties, ExplainDescriptionParam)
	assert.NotContains(t, baseTools[1].InputSchema.Properties, ExplainDescriptionParam)
	assert.NotContains(t, baseTools[1].InputSchema.Required, ExplainDescriptionParam)
	assert.NotContains(t, string(baseTools[2].RawInputSchema), ExplainDescriptionParam)
}
