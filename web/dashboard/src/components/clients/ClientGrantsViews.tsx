import type { DashboardMcpClient, DashboardOAuthGrant } from "@/lib/types";
import { formatExpiry, formatRelative, formatResourceLabel, formatShortDate } from "./utils";

interface GlobalGrantsTabProps {
  grants: DashboardOAuthGrant[];
  totalGrants: number;
  clients: DashboardMcpClient[];
  loading: boolean;
  search: string;
  busyKey: string | null;
  onSearchChange: (val: string) => void;
  onOpenClientGrants: (client: DashboardMcpClient) => void;
  onRevokeGrant: (grant: DashboardOAuthGrant) => void;
}

export function GlobalGrantsTab({
  grants,
  totalGrants,
  clients,
  loading,
  search,
  busyKey,
  onSearchChange,
  onOpenClientGrants,
  onRevokeGrant,
}: GlobalGrantsTabProps) {
  return (
    <div className="logs-sessions-pane">
      <div className="clients-pane-toolbar">
        <div>
          <h3 style={{ margin: "0 0 2px", fontSize: "1rem" }}>Active OAuth 2.1 Grants</h3>
          <p className="table-secondary" style={{ margin: 0 }}>
            Each row represents one authorized device or connector session (token family). Revoking a grant disconnects only that session.
          </p>
        </div>
        <input
          aria-label="Search OAuth grants"
          className="table-filter compact-filter clients-search-input"
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder="Filter by client, resource, IP, or User-Agent..."
          value={search}
        />
      </div>

      <div className="logs-subtable-wrap">
        <table className="data-table compact-table">
          <thead>
            <tr>
              <th>Client</th>
              <th>Target / Resource</th>
              <th>IP &amp; User-Agent</th>
              <th>Issued</th>
              <th>Last Used</th>
              <th>Expires</th>
              <th style={{ width: 92 }}>Action</th>
            </tr>
          </thead>
          <tbody>
            {loading && totalGrants === 0 ? (
              <tr>
                <td className="logs-empty-cell" colSpan={7}>
                  Loading active OAuth grants...
                </td>
              </tr>
            ) : grants.length === 0 ? (
              <tr>
                <td className="logs-empty-cell" colSpan={7}>
                  {totalGrants === 0
                    ? "No active OAuth 2.1 grants yet. Enable OAuth on a client and authorize from Gemini, Claude, or another OAuth MCP client."
                    : "No OAuth grants match your filter."}
                </td>
              </tr>
            ) : (
              grants.map((grant) => {
                const isRevoking = busyKey === `grant:${grant.family_id}`;
                const owner = clients.find((c) => c.name === grant.client_name);
                return (
                  <tr key={grant.family_id}>
                    <td>
                      {owner ? (
                        <button
                          className="logs-target-link table-primary"
                          onClick={() => onOpenClientGrants(owner)}
                          title="Open client grants drawer"
                          type="button"
                        >
                          {grant.client_name}
                        </button>
                      ) : (
                        <div className="table-primary">{grant.client_name}</div>
                      )}
                      <code className="table-secondary" title={grant.family_id}>
                        {grant.family_id.slice(0, 14)}
                      </code>
                    </td>
                    <td>
                      <code className="clients-grant-resource" title={grant.resource || "All endpoints"}>
                        {formatResourceLabel(grant.resource)}
                      </code>
                      <div className="table-secondary">scope: {grant.scope || "mcp"}</div>
                    </td>
                    <td>
                      <div>
                        <code>{grant.client_ip || "-"}</code>
                      </div>
                      <div className="table-secondary clients-grant-ua" title={grant.user_agent}>
                        {grant.user_agent || "-"}
                      </div>
                    </td>
                    <td className="mono-num" title={formatShortDate(grant.created_at)}>
                      {formatRelative(grant.created_at)}
                    </td>
                    <td
                      className="mono-num"
                      title={grant.last_used_at ? formatShortDate(grant.last_used_at) : "Not yet used"}
                    >
                      {formatRelative(grant.last_used_at)}
                    </td>
                    <td className="mono-num" title={formatShortDate(grant.refresh_expires_at)}>
                      {formatExpiry(grant.refresh_expires_at)}
                    </td>
                    <td>
                      <button
                        className="danger-action logs-compact-btn"
                        disabled={isRevoking}
                        onClick={() => onRevokeGrant(grant)}
                        type="button"
                      >
                        {isRevoking ? "..." : "Revoke"}
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

interface ClientGrantsPanelProps {
  client: DashboardMcpClient;
  grants: DashboardOAuthGrant[];
  loading: boolean;
  busyKey: string | null;
  onRefresh: () => void;
  onRevokeAll: () => void;
  onRevokeGrant: (grant: DashboardOAuthGrant) => void;
}

export function ClientGrantsPanel({
  client,
  grants,
  loading,
  busyKey,
  onRefresh,
  onRevokeAll,
  onRevokeGrant,
}: ClientGrantsPanelProps) {
  return (
    <div className="clients-drawer-section">
      <div className="clients-cred-card-head">
        <div>
          <h4>Authorized Sessions ({grants.length})</h4>
          <p className="table-secondary">
            Revoke individual devices or sessions without affecting others or your static Bearer token.
          </p>
        </div>
        <div className="row-actions">
          <button
            className="secondary-action logs-compact-btn"
            disabled={loading}
            onClick={onRefresh}
            type="button"
          >
            Refresh
          </button>
          {grants.length > 0 ? (
            <button
              className="danger-action logs-compact-btn"
              disabled={busyKey === `revoke-all:${client.name}`}
              onClick={onRevokeAll}
              type="button"
            >
              Revoke All
            </button>
          ) : null}
        </div>
      </div>

      {grants.length === 0 ? (
        <p className="empty-inline">
          {client.oauth_enabled
            ? "No active OAuth grants for this client yet."
            : "OAuth 2.1 is disabled for this client. Enable it in the Credentials tab first."}
        </p>
      ) : (
        <div className="clients-grant-list">
          {grants.map((grant) => {
            const isRevoking = busyKey === `grant:${grant.family_id}`;
            return (
              <div className="clients-grant-card" key={grant.family_id}>
                <div className="clients-grant-card-head">
                  <div>
                    <code className="clients-grant-resource" title={grant.resource || "All endpoints"}>
                      {formatResourceLabel(grant.resource)}
                    </code>
                    <div className="table-secondary">
                      Grant <code>{grant.family_id.slice(0, 14)}</code> · scope: {grant.scope || "mcp"}
                    </div>
                  </div>
                  <button
                    className="danger-action logs-compact-btn"
                    disabled={isRevoking}
                    onClick={() => onRevokeGrant(grant)}
                    type="button"
                  >
                    {isRevoking ? "..." : "Revoke"}
                  </button>
                </div>
                <dl className="clients-grant-meta">
                  <div>
                    <dt>IP</dt>
                    <dd>
                      <code>{grant.client_ip || "-"}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>User-Agent</dt>
                    <dd title={grant.user_agent}>
                      <code>{grant.user_agent || "-"}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>Issued</dt>
                    <dd title={formatShortDate(grant.created_at)}>{formatRelative(grant.created_at)}</dd>
                  </div>
                  <div>
                    <dt>Last Used</dt>
                    <dd title={grant.last_used_at ? formatShortDate(grant.last_used_at) : "Never"}>
                      {formatRelative(grant.last_used_at)}
                    </dd>
                  </div>
                  <div>
                    <dt>Refresh Expires</dt>
                    <dd title={formatShortDate(grant.refresh_expires_at)}>
                      {formatExpiry(grant.refresh_expires_at)}
                    </dd>
                  </div>
                </dl>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
