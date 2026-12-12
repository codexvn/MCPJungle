package model

import (
	"fmt"
	"testing"

	"github.com/mcpjungle/mcpjungle/pkg/types"
	"gorm.io/datatypes"
)

func TestMcpClient_CheckHasServerAccess(t *testing.T) {
	cases := []struct {
		name   string
		allow  datatypes.JSON
		server string
		want   bool
	}{
		{
			name:   "nil allow list",
			allow:  datatypes.JSON(nil),
			server: "server-1",
			want:   false,
		},
		{
			name:   "empty array",
			allow:  datatypes.JSON("[]"),
			server: "server-1",
			want:   false,
		},
		{
			name:   "global wildcard grants access",
			allow:  datatypes.JSON(fmt.Sprintf(`["%s"]`, types.AllowAllMcpServers)),
			server: "any-server",
			want:   true,
		},
		{
			name:   "global wildcard mixed with other names",
			allow:  datatypes.JSON(fmt.Sprintf(`["%s","server-a","server-b"]`, types.AllowAllMcpServers)),
			server: "any-server",
			want:   true,
		},
		{
			name:   "exact match allowed",
			allow:  datatypes.JSON(`["server-a","server-b"]`),
			server: "server-b",
			want:   true,
		},
		{
			name:   "exact match not present",
			allow:  datatypes.JSON(`["server-a","server-b"]`),
			server: "server-c",
			want:   false,
		},
		{
			name:   "malformed json returns false",
			allow:  datatypes.JSON("not-json"),
			server: "server-a",
			want:   false,
		},
		{
			name:   "unexpanded group binding fails closed",
			allow:  datatypes.JSON(`["group:development"]`),
			server: "group:development",
			want:   false,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client := &McpClient{AllowList: tc.allow}
			got := client.CheckHasServerAccess(tc.server)
			if got != tc.want {
				t.Fatalf("case %q: CheckHasServerAccess(%q) = %v, want %v", tc.name, tc.server, got, tc.want)
			}
		})
	}
}

func TestMcpClient_AllowedGroupNamesAndWithExpandedServers(t *testing.T) {
	orig := &McpClient{
		Name:      "agent-1",
		AllowList: datatypes.JSON(`["group:dev","jira","group:dev","group:ops","group: "]`),
	}
	groups := orig.AllowedGroupNames()
	if len(groups) != 2 || groups[0] != "dev" || groups[1] != "ops" {
		t.Fatalf("AllowedGroupNames() = %v, want [dev ops]", groups)
	}

	expanded := orig.WithExpandedServers([]string{"wiki", "jira", "group:ignored"})
	if !expanded.CheckHasServerAccess("wiki") || !expanded.CheckHasServerAccess("jira") {
		t.Fatalf("expected expanded client to allow wiki and jira, allow_list=%s", string(expanded.AllowList))
	}
	if expanded.CheckHasServerAccess("other") {
		t.Fatalf("expected expanded client to deny other")
	}
	// Original client must remain untouched (immutable).
	if orig.CheckHasServerAccess("wiki") {
		t.Fatalf("original client AllowList was unexpectedly mutated: %s", string(orig.AllowList))
	}
}
