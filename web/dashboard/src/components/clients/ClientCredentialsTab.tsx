import type {
  DashboardMcpClient,
  DashboardMcpClientOAuthResponse,
  DashboardMcpClientWithToken,
  DashboardToolGroup,
} from "@/lib/types";
import { CopyButton } from "../CopyButton";
import { formatRelative, formatShortDate, GROUP_ALLOW_PREFIX } from "./utils";

interface ClientCredentialsTabProps {
  client: DashboardMcpClient;
  toolGroups: DashboardToolGroup[];
  activeGrantCount: number;
  baseOrigin: string;
  knownOrigins: string[];
  effectiveConnectOrigin: string;
  connectOriginInput: string;
  connectTarget: string;
  connectMode: "discovery" | "eager";
  connectExplain: "off" | "write" | "all";
  activeMcpUrl: string;
  activeOAuthMetadataUrl: string;
  bearerConfigJSON: string;
  activeBearerReveal: DashboardMcpClientWithToken | null;
  activeOAuthReveal: DashboardMcpClientOAuthResponse | null;
  oauthRedirectText: string;
  oauthBusy: boolean;
  oauthError: string;
  newSecretLabel: string;
  busyKey: string | null;
  onConnectOriginInputChange: (val: string) => void;
  onSaveCurrentOrigin: () => void;
  onSelectConnectOrigin: (origin: string) => void;
  onConnectTargetChange: (target: string) => void;
  onConnectModeChange: (mode: "discovery" | "eager") => void;
  onConnectExplainChange: (mode: "off" | "write" | "all") => void;
  onDismissBearerReveal: () => void;
  onDismissOAuthReveal: () => void;
  onOpenGrantsTab: () => void;
  onNewSecretLabelChange: (val: string) => void;
  onAddOAuthSecret: () => void;
  onDeleteOAuthSecret: (secretId: number, preview: string, label?: string) => void;
  onOAuthRedirectTextChange: (val: string) => void;
  onSaveOAuth: (rotateSecret: boolean) => void;
  onDisableOAuth: () => void;
  onRotateBearerToken: () => void;
}

export function ClientCredentialsTab({
  client,
  toolGroups,
  activeGrantCount,
  baseOrigin,
  knownOrigins,
  effectiveConnectOrigin,
  connectOriginInput,
  connectTarget,
  connectMode,
  connectExplain,
  activeMcpUrl,
  activeOAuthMetadataUrl,
  bearerConfigJSON,
  activeBearerReveal,
  activeOAuthReveal,
  oauthRedirectText,
  oauthBusy,
  oauthError,
  newSecretLabel,
  busyKey,
  onConnectOriginInputChange,
  onSaveCurrentOrigin,
  onSelectConnectOrigin,
  onConnectTargetChange,
  onConnectModeChange,
  onConnectExplainChange,
  onDismissBearerReveal,
  onDismissOAuthReveal,
  onOpenGrantsTab,
  onNewSecretLabelChange,
  onAddOAuthSecret,
  onDeleteOAuthSecret,
  onOAuthRedirectTextChange,
  onSaveOAuth,
  onDisableOAuth,
  onRotateBearerToken,
}: ClientCredentialsTabProps) {
  return (
    <div className="clients-drawer-section">
      {/* Card 1: Quick Connect URLs */}
      <div className="clients-cred-card clients-connect-card">
        <div className="clients-cred-card-head">
          <div>
            <h4>Quick Connect URLs</h4>
            <p className="table-secondary">
              Ready-to-copy MCP endpoints for this client. Save your public gateway URL once to reuse it here.
            </p>
          </div>
        </div>

        <div className="clients-connect-origin-row">
          <input
            aria-label="Gateway base URL"
            className="table-filter form-input"
            onChange={(e) => onConnectOriginInputChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                onSaveCurrentOrigin();
              }
            }}
            placeholder={baseOrigin}
            value={connectOriginInput}
          />
          <button
            className="secondary-action logs-compact-btn"
            onClick={onSaveCurrentOrigin}
            title="Save this gateway base URL in browser storage"
            type="button"
          >
            Save URL
          </button>
        </div>

        {knownOrigins.length > 0 ? (
          <div className="clients-origin-chips">
            {knownOrigins.map((origin) => {
              const isActive = effectiveConnectOrigin === origin;
              return (
                <button
                  className={`clients-origin-chip ${isActive ? "is-active" : ""}`}
                  key={origin}
                  onClick={() => onSelectConnectOrigin(origin)}
                  title={`Use ${origin}`}
                  type="button"
                >
                  <code>{origin}</code>
                </button>
              );
            })}
          </div>
        ) : null}

        <div className="clients-connect-controls">
          <select
            aria-label="Target MCP endpoint"
            className="table-filter compact-filter compact-select"
            onChange={(e) => onConnectTargetChange(e.target.value)}
            value={connectTarget}
          >
            <option value="global">Global (/mcp)</option>
            {toolGroups.map((g) => {
              const bound = client.allow_list.includes(`${GROUP_ALLOW_PREFIX}${g.name}`);
              return (
                <option key={g.name} value={`${GROUP_ALLOW_PREFIX}${g.name}`}>
                  {`Group: ${g.name}${bound ? " (bound)" : ""}`}
                </option>
              );
            })}
          </select>

          <div className="logs-view-toggle" role="group" aria-label="MCP transport mode">
            <button
              aria-pressed={connectMode === "discovery"}
              className={`logs-view-toggle-btn ${connectMode === "discovery" ? "is-active" : ""}`}
              onClick={() => onConnectModeChange("discovery")}
              type="button"
            >
              Discovery
            </button>
            <button
              aria-pressed={connectMode === "eager"}
              className={`logs-view-toggle-btn ${connectMode === "eager" ? "is-active" : ""}`}
              onClick={() => onConnectModeChange("eager")}
              type="button"
            >
              Eager
            </button>
          </div>

          <div className="clients-explain-group">
            <span className="clients-explain-label">Explain</span>
            <div className="logs-view-toggle" role="group" aria-label="Tool call intent description mode">
              <button
                aria-pressed={connectExplain === "off"}
                className={`logs-view-toggle-btn ${connectExplain === "off" ? "is-active" : ""}`}
                onClick={() => onConnectExplainChange("off")}
                title="Do not require a call description parameter"
                type="button"
              >
                Off
              </button>
              <button
                aria-pressed={connectExplain === "write"}
                className={`logs-view-toggle-btn ${connectExplain === "write" ? "is-active" : ""}`}
                onClick={() => onConnectExplainChange("write")}
                title={
                  connectMode === "discovery"
                    ? "Require __description on execute_tool (mutating/unannotated calls)"
                    : "Require __description on non-read-only tools (mutating/unannotated calls)"
                }
                type="button"
              >
                Write
              </button>
              <button
                aria-pressed={connectExplain === "all"}
                className={`logs-view-toggle-btn ${connectExplain === "all" ? "is-active" : ""}`}
                onClick={() => onConnectExplainChange("all")}
                title={
                  connectMode === "discovery"
                    ? "Require __description on both execute_tool and execute_readonly_tool"
                    : "Require __description on all tools"
                }
                type="button"
              >
                All
              </button>
            </div>
          </div>
        </div>

        <div className="clients-oauth-cred-grid">
          <div className="clients-oauth-cred-row">
            <span className="clients-oauth-cred-label">MCP Server URL</span>
            <div className="clients-token-row">
              <code>{activeMcpUrl}</code>
              <CopyButton ariaLabel="Copy MCP Server URL" title="Copy MCP Server URL" value={activeMcpUrl} />
            </div>
          </div>
          {client.oauth_enabled ? (
            <div className="clients-oauth-cred-row">
              <span className="clients-oauth-cred-label">OAuth Discovery Metadata</span>
              <div className="clients-token-row">
                <code>{activeOAuthMetadataUrl}</code>
                <CopyButton
                  ariaLabel="Copy OAuth Discovery Metadata URL"
                  title="Copy OAuth Discovery Metadata URL"
                  value={activeOAuthMetadataUrl}
                />
              </div>
            </div>
          ) : null}
        </div>
      </div>

      {/* Card 2: OAuth 2.1 + PKCE (Multi-Secret) */}
      <div className="clients-cred-card">
        <div className="clients-cred-card-head">
          <div>
            <h4>OAuth 2.1 + PKCE</h4>
            <p className="table-secondary">
              For cloud web connectors (Gemini, Claude.ai, ChatGPT) using Authorization Code + PKCE.
            </p>
          </div>
          <span className={`status-badge ${client.oauth_enabled ? "status-good" : "status-muted"}`}>
            {client.oauth_enabled ? "Enabled" : "Disabled"}
          </span>
        </div>

        {activeOAuthReveal ? (
          <div className="clients-one-time-box clients-one-time-oauth">
            <div className="clients-one-time-head">
              <strong>
                {activeOAuthReveal.secret?.label
                  ? `New OAuth Secret "${activeOAuthReveal.secret.label}" (copy now)`
                  : "One-time OAuth Client Secret (copy now)"}
              </strong>
              <button className="secondary-action logs-compact-btn" onClick={onDismissOAuthReveal} type="button">
                Dismiss
              </button>
            </div>
            <div className="clients-oauth-cred-grid">
              <div className="clients-oauth-cred-row">
                <span className="clients-oauth-cred-label">MCP Server URL</span>
                <div className="clients-token-row">
                  <code>{activeMcpUrl}</code>
                  <CopyButton ariaLabel="Copy MCP Server URL" title="Copy MCP Server URL" value={activeMcpUrl} />
                </div>
              </div>
              <div className="clients-oauth-cred-row">
                <span className="clients-oauth-cred-label">Client ID</span>
                <div className="clients-token-row">
                  <code>{activeOAuthReveal.oauth_client_id}</code>
                  <CopyButton
                    ariaLabel="Copy OAuth Client ID"
                    title="Copy OAuth Client ID"
                    value={activeOAuthReveal.oauth_client_id ?? ""}
                  />
                </div>
              </div>
              <div className="clients-oauth-cred-row">
                <span className="clients-oauth-cred-label">Client Secret</span>
                <div className="clients-token-row">
                  <code>{activeOAuthReveal.oauth_client_secret}</code>
                  <CopyButton
                    ariaLabel="Copy OAuth Client Secret"
                    title="Copy OAuth Client Secret"
                    value={activeOAuthReveal.oauth_client_secret ?? ""}
                  />
                </div>
              </div>
            </div>
          </div>
        ) : null}

        {client.oauth_enabled ? (
          <>
            <div className="clients-oauth-info-box">
              <div className="clients-oauth-info-row">
                <span>Client ID</span>
                <div className="inline-copy">
                  <code>{client.oauth_client_id}</code>
                  <CopyButton
                    ariaLabel="Copy OAuth Client ID"
                    title="Copy OAuth Client ID"
                    value={client.oauth_client_id ?? ""}
                  />
                </div>
              </div>
              <div className="clients-oauth-info-row">
                <span>Active grants</span>
                <button className="logs-target-link" onClick={onOpenGrantsTab} type="button">
                  <strong>{activeGrantCount} active</strong>
                </button>
              </div>
            </div>

            <div className="clients-secrets-section">
              <div className="clients-acl-subhead">
                <strong>{`Client Secrets (${(client.oauth_secrets ?? []).length})`}</strong>
                <span className="table-secondary">
                  Add a new secret for another connector without revoking existing sessions
                </span>
              </div>

              <div className="clients-connect-origin-row">
                <input
                  aria-label="New OAuth secret label"
                  className="table-filter form-input"
                  onChange={(e) => onNewSecretLabelChange(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      onAddOAuthSecret();
                    }
                  }}
                  placeholder="Optional label (e.g. Gemini Web, Claude Desktop)..."
                  value={newSecretLabel}
                />
                <button
                  className="primary-action logs-compact-btn"
                  disabled={oauthBusy}
                  onClick={onAddOAuthSecret}
                  type="button"
                >
                  {oauthBusy ? "Adding..." : "+ Add Secret"}
                </button>
              </div>

              {(client.oauth_secrets ?? []).length > 0 ? (
                <div className="clients-secret-list">
                  {(client.oauth_secrets ?? []).map((sec) => {
                    const isDeletingSecret = busyKey === `secret:${sec.id}`;
                    return (
                      <div className="clients-secret-row" key={sec.id}>
                        <div className="clients-secret-info">
                          <div className="clients-secret-head">
                            <strong>{sec.label || `Secret #${sec.id}`}</strong>
                            <code>{sec.secret_preview}</code>
                          </div>
                          <div className="table-secondary clients-secret-meta">
                            <span title={formatShortDate(sec.created_at)}>
                              Created {formatRelative(sec.created_at)}
                            </span>
                            <span>·</span>
                            <span title={sec.last_used_at ? formatShortDate(sec.last_used_at) : "Never used"}>
                              Last used {formatRelative(sec.last_used_at)}
                            </span>
                          </div>
                        </div>
                        <button
                          className="danger-action logs-compact-btn"
                          disabled={isDeletingSecret || oauthBusy}
                          onClick={() => onDeleteOAuthSecret(sec.id, sec.secret_preview, sec.label)}
                          type="button"
                        >
                          {isDeletingSecret ? "..." : "Delete"}
                        </button>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <p className="empty-inline">
                  No active client secrets. Click &quot;+ Add Secret&quot; above to allow OAuth token exchanges.
                </p>
              )}
            </div>
          </>
        ) : null}

        <label className="form-field">
          <span>Allowed Redirect URIs (optional, one per line)</span>
          <textarea
            className="table-filter form-input clients-oauth-textarea"
            onChange={(e) => onOAuthRedirectTextChange(e.target.value)}
            placeholder={
              "Leave blank to allow any HTTPS callback URL after admin approval.\nOr lock to exact URIs, e.g.:\nhttps://oauth-redirect.googleusercontent.com/r/..."
            }
            rows={3}
            value={oauthRedirectText}
          />
          <span className="table-secondary">
            When blank, the consent page highlights the exact redirect domain so you can verify it before approving.
          </span>
        </label>

        {oauthError ? <p className="form-error">{oauthError}</p> : null}

        <div className="clients-drawer-actions">
          {client.oauth_enabled ? (
            <div className="row-actions">
              <button
                className="secondary-action logs-compact-btn"
                disabled={oauthBusy}
                onClick={() => onSaveOAuth(true)}
                title="Replace all secrets and revoke all active OAuth grants"
                type="button"
              >
                Reset All Secrets
              </button>
              <button
                className="danger-action logs-compact-btn"
                disabled={oauthBusy}
                onClick={onDisableOAuth}
                type="button"
              >
                Disable OAuth
              </button>
            </div>
          ) : (
            <span />
          )}
          <button
            className="primary-action logs-compact-btn"
            disabled={oauthBusy}
            onClick={() => onSaveOAuth(false)}
            type="button"
          >
            {oauthBusy
              ? "Saving..."
              : client.oauth_enabled
                ? "Save Redirect URIs"
                : "Enable OAuth & Generate Secret"}
          </button>
        </div>
      </div>

      {/* Card 3: Static Bearer Token */}
      <div className="clients-cred-card">
        <div className="clients-cred-card-head">
          <div>
            <h4>Static Bearer Token</h4>
            <p className="table-secondary">
              For local CLI and IDE clients (Claude Code, Codex, Cursor, Gemini CLI).
            </p>
          </div>
          <button
            className="secondary-action logs-compact-btn"
            disabled={busyKey === `rotate:${client.name}`}
            onClick={onRotateBearerToken}
            type="button"
          >
            {busyKey === `rotate:${client.name}` ? "Rotating..." : "Rotate Token"}
          </button>
        </div>

        <div className="clients-oauth-info-box">
          <div className="clients-oauth-info-row">
            <span>Current token</span>
            <code>{client.token_preview || "••••••••"}</code>
          </div>
        </div>

        {activeBearerReveal ? (
          <div className="clients-one-time-box">
            <div className="clients-one-time-head">
              <strong>One-time plaintext token</strong>
              <button className="secondary-action logs-compact-btn" onClick={onDismissBearerReveal} type="button">
                Dismiss
              </button>
            </div>
            <div className="clients-token-row">
              <code>{activeBearerReveal.access_token}</code>
              <CopyButton
                ariaLabel="Copy access token"
                title="Copy access token"
                value={activeBearerReveal.access_token}
              />
            </div>
          </div>
        ) : null}

        <div className="clients-snippet-block">
          <div className="clients-acl-subhead">
            <strong>Client JSON Config</strong>
            <CopyButton
              ariaLabel="Copy MCP client config JSON"
              title="Copy MCP client config JSON"
              value={bearerConfigJSON}
            />
          </div>
          <pre className="schema-code clients-snippet-code">
            <code>{bearerConfigJSON}</code>
          </pre>
        </div>
      </div>
    </div>
  );
}
