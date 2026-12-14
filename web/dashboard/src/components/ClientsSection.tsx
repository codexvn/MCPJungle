import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import type {
  DashboardMcpClient,
  DashboardMcpClientOAuthResponse,
  DashboardMcpClientWithToken,
  DashboardOAuthGrant,
  DashboardServer,
  DashboardToolGroup,
} from "@/lib/types";
import { ClientAclPicker } from "./clients/ClientAclPicker";
import {
  ClientCreateModal,
  createEmptyCreateForm,
  type CreateClientFormState,
} from "./clients/ClientCreateModal";
import { ClientCredentialsTab } from "./clients/ClientCredentialsTab";
import { ClientGrantsPanel, GlobalGrantsTab } from "./clients/ClientGrantsViews";
import {
  buildAllowList,
  formatShortDate,
  GROUP_ALLOW_PREFIX,
  loadSavedOrigins,
  loadStoredConnectOrigin,
  parseRedirectLines,
  persistConnectOrigin,
  persistSavedOrigins,
  splitAllowList,
  tryExtractOrigin,
  type AccessFormState,
} from "./clients/utils";

type ClientsWorkspaceTab = "clients" | "grants";
type ManageDrawerTab = "access" | "credentials" | "grants";

export function ClientsSection({
  servers,
  toolGroups,
  primaryEndpoint,
  onFeedback,
  onClientsChanged,
}: {
  servers: DashboardServer[];
  toolGroups: DashboardToolGroup[];
  primaryEndpoint: string;
  onFeedback: (tone: "success" | "error", message: string) => void;
  onClientsChanged?: (clientNames: string[]) => void;
}) {
  const [activeTab, setActiveTab] = useState<ClientsWorkspaceTab>("clients");

  const [clients, setClients] = useState<DashboardMcpClient[]>([]);
  const [clientsLoading, setClientsLoading] = useState(true);
  const [allGrants, setAllGrants] = useState<DashboardOAuthGrant[]>([]);
  const [grantsLoaded, setGrantsLoaded] = useState(false);
  const [grantsLoading, setGrantsLoading] = useState(false);

  const [clientSearch, setClientSearch] = useState("");
  const [grantSearch, setGrantSearch] = useState("");
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [createForm, setCreateForm] = useState<CreateClientFormState>(createEmptyCreateForm());
  const [createError, setCreateError] = useState("");
  const [creating, setCreating] = useState(false);

  const [managedClientName, setManagedClientName] = useState<string | null>(null);
  const [drawerTab, setDrawerTab] = useState<ManageDrawerTab>("access");
  const [accessForm, setAccessForm] = useState<AccessFormState>({
    description: "",
    allowAll: false,
    selectedGroups: [],
    selectedServers: [],
  });
  const [accessSaving, setAccessSaving] = useState(false);
  const [accessError, setAccessError] = useState("");

  const [oauthRedirectText, setOAuthRedirectText] = useState("");
  const [oauthBusy, setOAuthBusy] = useState(false);
  const [oauthError, setOAuthError] = useState("");
  const [newSecretLabel, setNewSecretLabel] = useState("");

  const [connectOriginInput, setConnectOriginInput] = useState<string>(() => loadStoredConnectOrigin());
  const [savedOrigins, setSavedOrigins] = useState<string[]>(() => loadSavedOrigins());
  const [connectTarget, setConnectTarget] = useState<string>("global");
  const [connectMode, setConnectMode] = useState<"discovery" | "eager">("discovery");
  const [connectExplain, setConnectExplain] = useState<"off" | "write" | "all">("off");

  const [issuedBearer, setIssuedBearer] = useState<DashboardMcpClientWithToken | null>(null);
  const [issuedOAuth, setIssuedOAuth] = useState<DashboardMcpClientOAuthResponse | null>(null);

  const loadClients = useCallback(async () => {
    setClientsLoading(true);
    try {
      const resp = await api.clients();
      const list = resp.clients ?? [];
      setClients(list);
      onClientsChanged?.(list.map((c) => c.name));
    } catch (err) {
      onFeedback("error", err instanceof Error ? err.message : "Failed to load MCP clients");
    } finally {
      setClientsLoading(false);
    }
  }, [onFeedback, onClientsChanged]);

  const loadAllGrants = useCallback(async () => {
    setGrantsLoading(true);
    try {
      const resp = await api.oauthGrants();
      setAllGrants(resp.grants ?? []);
      setGrantsLoaded(true);
    } catch (err) {
      onFeedback("error", err instanceof Error ? err.message : "Failed to load OAuth grants");
    } finally {
      setGrantsLoading(false);
    }
  }, [onFeedback]);

  useEffect(() => {
    void loadClients();
    void loadAllGrants();
  }, [loadClients, loadAllGrants]);

  useEffect(() => {
    function onKeyDown(ev: KeyboardEvent) {
      if (ev.key === "Escape") {
        if (createOpen) {
          setCreateOpen(false);
        } else if (managedClientName) {
          setManagedClientName(null);
        }
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [createOpen, managedClientName]);

  const managedClient = useMemo(
    () => (managedClientName ? clients.find((c) => c.name === managedClientName) ?? null : null),
    [clients, managedClientName],
  );

  const activeGrantsByClient = useMemo(() => {
    const counts = new Map<string, number>();
    for (const g of allGrants) {
      counts.set(g.client_name, (counts.get(g.client_name) ?? 0) + 1);
    }
    return counts;
  }, [allGrants]);

  const managedClientGrants = useMemo(
    () => (managedClientName ? allGrants.filter((g) => g.client_name === managedClientName) : []),
    [allGrants, managedClientName],
  );

  const registeredServerNames = useMemo(() => servers.map((s) => s.name).sort(), [servers]);
  const allGroupNames = useMemo(() => toolGroups.map((g) => g.name).sort(), [toolGroups]);

  const filteredClients = useMemo(() => {
    const term = clientSearch.trim().toLowerCase();
    if (!term) return clients;
    return clients.filter(
      (c) =>
        c.name.toLowerCase().includes(term) ||
        c.description.toLowerCase().includes(term) ||
        (c.oauth_client_id ?? "").toLowerCase().includes(term) ||
        c.allow_list.some((s) => s.toLowerCase().includes(term)) ||
        (c.resolved_servers ?? []).some((s) => s.toLowerCase().includes(term)),
    );
  }, [clients, clientSearch]);

  const filteredGrants = useMemo(() => {
    const term = grantSearch.trim().toLowerCase();
    if (!term) return allGrants;
    return allGrants.filter(
      (g) =>
        g.client_name.toLowerCase().includes(term) ||
        g.family_id.toLowerCase().includes(term) ||
        (g.resource ?? "").toLowerCase().includes(term) ||
        (g.client_ip ?? "").toLowerCase().includes(term) ||
        (g.user_agent ?? "").toLowerCase().includes(term),
    );
  }, [allGrants, grantSearch]);

  const drawerGroupChoices = useMemo(() => {
    const merged = new Set<string>(allGroupNames);
    for (const g of accessForm.selectedGroups) {
      if (g) merged.add(g);
    }
    return Array.from(merged).sort();
  }, [allGroupNames, accessForm.selectedGroups]);

  const drawerServerChoices = useMemo(() => {
    const merged = new Set<string>(registeredServerNames);
    for (const s of accessForm.selectedServers) {
      if (s !== "*" && !s.startsWith(GROUP_ALLOW_PREFIX)) merged.add(s);
    }
    return Array.from(merged).sort();
  }, [registeredServerNames, accessForm.selectedServers]);

  function focusConnectTargetForAllowList(allowList: string[]) {
    const boundGroups = allowList
      .filter((e) => e.startsWith(GROUP_ALLOW_PREFIX))
      .map((e) => e.slice(GROUP_ALLOW_PREFIX.length).trim())
      .filter(Boolean);
    setConnectTarget(boundGroups.length >= 1 ? `${GROUP_ALLOW_PREFIX}${boundGroups[0]}` : "global");
    setConnectMode("discovery");
  }

  function openManageDrawer(client: DashboardMcpClient, tab: ManageDrawerTab = "access") {
    const split = splitAllowList(client.allow_list);
    setManagedClientName(client.name);
    setDrawerTab(tab);
    setAccessForm({
      description: client.description || "",
      allowAll: split.allowAll,
      selectedGroups: split.groups,
      selectedServers: split.servers,
    });
    setAccessError("");
    setOAuthRedirectText((client.oauth_redirect_uris ?? []).join("\n"));
    setOAuthError("");
    setNewSecretLabel("");
    focusConnectTargetForAllowList(client.allow_list);
    if (tab === "grants") {
      void loadAllGrants();
    }
  }

  function openCreateModal() {
    setCreateForm(createEmptyCreateForm());
    setCreateError("");
    setCreateOpen(true);
  }

  async function handleCreateSubmit() {
    const name = createForm.name.trim();
    if (!name) {
      setCreateError("Client name is required.");
      return;
    }
    setCreateError("");
    setCreating(true);
    try {
      const created = await api.createClient({
        name,
        description: createForm.description.trim(),
        allow_list: buildAllowList(createForm),
        access_token: createForm.customToken.trim() || undefined,
      });
      setCreateOpen(false);
      setIssuedBearer(created);
      focusConnectTargetForAllowList(created.allow_list);
      onFeedback("success", `MCP client "${created.name}" created.`);
      await loadClients();
      openManageDrawer(created, "credentials");
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to create client";
      setCreateError(msg);
      onFeedback("error", msg);
    } finally {
      setCreating(false);
    }
  }

  async function handleSaveAccess() {
    if (!managedClient) return;
    setAccessError("");
    setAccessSaving(true);
    try {
      await api.updateClient(managedClient.name, {
        description: accessForm.description.trim(),
        allow_list: buildAllowList(accessForm),
      });
      onFeedback("success", `Access rules updated for "${managedClient.name}".`);
      await loadClients();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to update client access";
      setAccessError(msg);
      onFeedback("error", msg);
    } finally {
      setAccessSaving(false);
    }
  }

  async function handleRotateBearerToken(client: DashboardMcpClient) {
    if (
      !window.confirm(
        `Rotate static Bearer token for "${client.name}"? The previous static token will stop working immediately.`,
      )
    ) {
      return;
    }
    setBusyKey(`rotate:${client.name}`);
    try {
      const rotated = await api.rotateClientToken(client.name);
      setIssuedBearer(rotated);
      focusConnectTargetForAllowList(rotated.allow_list);
      onFeedback("success", `Static Bearer token rotated for "${client.name}".`);
      await loadClients();
    } catch (err) {
      onFeedback("error", err instanceof Error ? err.message : "Failed to rotate token");
    } finally {
      setBusyKey(null);
    }
  }

  async function handleSaveOAuth(rotateSecret = false) {
    if (!managedClient) return;
    if (
      rotateSecret &&
      !window.confirm(
        `Rotate OAuth client secret for "${managedClient.name}"? All active OAuth grants for this client will be revoked immediately.`,
      )
    ) {
      return;
    }
    setOAuthBusy(true);
    setOAuthError("");
    try {
      const payload = rotateSecret
        ? { rotate_secret: true }
        : { redirect_uris: parseRedirectLines(oauthRedirectText), rotate_secret: false };
      const resp = await api.provisionClientOAuth(managedClient.name, payload);
      if (!rotateSecret) {
        setOAuthRedirectText((resp.oauth_redirect_uris ?? []).join("\n"));
      }
      if (resp.oauth_client_secret) {
        setIssuedOAuth(resp);
      }
      onFeedback(
        "success",
        rotateSecret
          ? `OAuth client secret rotated for "${resp.name}".`
          : resp.oauth_client_secret
            ? `OAuth 2.1 enabled for "${resp.name}".`
            : `OAuth 2.1 redirect URIs updated for "${resp.name}".`,
      );
      await Promise.all([loadClients(), loadAllGrants()]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to update OAuth settings";
      setOAuthError(msg);
      onFeedback("error", msg);
    } finally {
      setOAuthBusy(false);
    }
  }

  async function handleAddOAuthSecret() {
    if (!managedClient) return;
    setOAuthBusy(true);
    setOAuthError("");
    try {
      const resp = await api.createClientOAuthSecret(managedClient.name, newSecretLabel.trim() || undefined);
      setNewSecretLabel("");
      if (resp.oauth_client_secret) {
        setIssuedOAuth(resp);
      }
      onFeedback(
        "success",
        `Added new OAuth client secret for "${resp.name}". Existing secrets and grants remain active.`,
      );
      await loadClients();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to create OAuth client secret";
      setOAuthError(msg);
      onFeedback("error", msg);
    } finally {
      setOAuthBusy(false);
    }
  }

  async function handleDeleteOAuthSecret(secretId: number, preview: string, label?: string) {
    if (!managedClient) return;
    const desc = label ? `"${label}" (${preview})` : preview;
    if (
      !window.confirm(
        `Delete OAuth client secret ${desc} from "${managedClient.name}"? Connectors using other secrets remain unaffected.`,
      )
    ) {
      return;
    }
    setBusyKey(`secret:${secretId}`);
    setOAuthError("");
    try {
      await api.deleteClientOAuthSecret(managedClient.name, secretId);
      onFeedback("success", `Deleted OAuth client secret ${preview}.`);
      await loadClients();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to delete OAuth client secret";
      setOAuthError(msg);
      onFeedback("error", msg);
    } finally {
      setBusyKey(null);
    }
  }

  async function handleDisableOAuth() {
    if (!managedClient) return;
    if (
      !window.confirm(
        `Disable OAuth 2.1 for "${managedClient.name}"? Its OAuth credentials and active grants will be revoked immediately. Static Bearer token remains unaffected.`,
      )
    ) {
      return;
    }
    setOAuthBusy(true);
    setOAuthError("");
    try {
      await api.disableClientOAuth(managedClient.name);
      if (issuedOAuth?.name === managedClient.name) {
        setIssuedOAuth(null);
      }
      setOAuthRedirectText("");
      onFeedback("success", `OAuth 2.1 disabled for "${managedClient.name}".`);
      await Promise.all([loadClients(), loadAllGrants()]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to disable OAuth";
      setOAuthError(msg);
      onFeedback("error", msg);
    } finally {
      setOAuthBusy(false);
    }
  }

  async function handleRevokeSingleGrant(grant: DashboardOAuthGrant) {
    if (
      !window.confirm(
        `Revoke OAuth grant ${grant.family_id} for "${grant.client_name}"? Only this device/session will be disconnected.`,
      )
    ) {
      return;
    }
    setBusyKey(`grant:${grant.family_id}`);
    try {
      await api.revokeClientOAuthGrant(grant.client_name, grant.family_id);
      onFeedback("success", `Revoked OAuth grant ${grant.family_id} for "${grant.client_name}".`);
      await Promise.all([loadClients(), loadAllGrants()]);
    } catch (err) {
      onFeedback("error", err instanceof Error ? err.message : "Failed to revoke OAuth grant");
    } finally {
      setBusyKey(null);
    }
  }

  async function handleRevokeAllClientGrants(clientName: string) {
    if (
      !window.confirm(
        `Revoke all active OAuth grants for "${clientName}"? Every OAuth-connected device will need to re-authorize.`,
      )
    ) {
      return;
    }
    setBusyKey(`revoke-all:${clientName}`);
    try {
      const resp = await api.revokeClientOAuthTokens(clientName);
      onFeedback("success", `Revoked ${resp.revoked} OAuth token(s) for "${clientName}".`);
      await Promise.all([loadClients(), loadAllGrants()]);
    } catch (err) {
      onFeedback("error", err instanceof Error ? err.message : "Failed to revoke OAuth grants");
    } finally {
      setBusyKey(null);
    }
  }

  async function handleDeleteClient(client: DashboardMcpClient) {
    if (
      !window.confirm(
        `Delete MCP client "${client.name}"? Both its static Bearer token and all OAuth grants will be revoked immediately.`,
      )
    ) {
      return;
    }
    setBusyKey(`delete:${client.name}`);
    try {
      await api.deleteClient(client.name);
      if (managedClientName === client.name) setManagedClientName(null);
      if (issuedBearer?.name === client.name) setIssuedBearer(null);
      if (issuedOAuth?.name === client.name) setIssuedOAuth(null);
      onFeedback("success", `MCP client "${client.name}" deleted.`);
      await Promise.all([loadClients(), loadAllGrants()]);
    } catch (err) {
      onFeedback("error", err instanceof Error ? err.message : "Failed to delete client");
    } finally {
      setBusyKey(null);
    }
  }

  const baseOrigin = useMemo(() => {
    try {
      return new URL(primaryEndpoint).origin;
    } catch {
      return window.location.origin;
    }
  }, [primaryEndpoint]);

  const knownOrigins = useMemo(() => {
    const ordered: string[] = [];
    const seen = new Set<string>();
    const push = (raw?: string) => {
      const origin = tryExtractOrigin(raw);
      if (origin && !seen.has(origin)) {
        seen.add(origin);
        ordered.push(origin);
      }
    };
    for (const g of allGrants) push(g.resource);
    for (const s of savedOrigins) push(s);
    push(baseOrigin);
    return ordered;
  }, [allGrants, savedOrigins, baseOrigin]);

  const effectiveConnectOrigin = useMemo(
    () => tryExtractOrigin(connectOriginInput) || knownOrigins[0] || baseOrigin,
    [connectOriginInput, knownOrigins, baseOrigin],
  );

  function selectConnectOrigin(origin: string) {
    setConnectOriginInput(origin);
    persistConnectOrigin(origin);
  }

  function handleSaveCurrentOrigin() {
    const normalized = tryExtractOrigin(connectOriginInput);
    if (!normalized) {
      onFeedback("error", "Enter a valid http:// or https:// base URL (e.g. https://gateway.example.com:8443).");
      return;
    }
    selectConnectOrigin(normalized);
    setSavedOrigins((prev) => {
      if (prev.includes(normalized)) return prev;
      const next = [normalized, ...prev];
      persistSavedOrigins(next);
      return next;
    });
    onFeedback("success", `Saved gateway base URL ${normalized}.`);
  }

  const activeMcpUrl = useMemo(() => {
    const params = new URLSearchParams();
    if (connectMode === "discovery") {
      params.set("mode", "discovery");
    }
    if (connectExplain !== "off") {
      params.set("explain", connectExplain);
    }
    const qs = params.toString();
    const suffix = qs ? `?${qs}` : "";
    if (connectTarget.startsWith(GROUP_ALLOW_PREFIX)) {
      const gName = connectTarget.slice(GROUP_ALLOW_PREFIX.length).trim();
      if (gName) {
        return `${effectiveConnectOrigin}/v0/groups/${encodeURIComponent(gName)}/mcp${suffix}`;
      }
    }
    return `${effectiveConnectOrigin}/mcp${suffix}`;
  }, [effectiveConnectOrigin, connectTarget, connectMode, connectExplain]);

  const activeOAuthMetadataUrl = `${effectiveConnectOrigin}/.well-known/oauth-authorization-server`;

  const activeBearerReveal =
    managedClient && issuedBearer && issuedBearer.name === managedClient.name ? issuedBearer : null;
  const activeOAuthReveal =
    managedClient && issuedOAuth && issuedOAuth.name === managedClient.name && issuedOAuth.oauth_client_secret
      ? issuedOAuth
      : null;

  const bearerConfigJSON = useMemo(() => {
    if (!managedClient) return "";
    const tokenValue = activeBearerReveal ? activeBearerReveal.access_token : "<YOUR_BEARER_TOKEN>";
    return JSON.stringify(
      {
        mcpServers: {
          mcpjungle: {
            url: activeMcpUrl,
            headers: {
              Authorization: `Bearer ${tokenValue}`,
            },
          },
        },
      },
      null,
      2,
    );
  }, [managedClient, activeBearerReveal, activeMcpUrl]);

  return (
    <section className="panel logs-workspace clients-workspace">
      <div className="logs-tabbar">
        <div className="logs-tabs" role="tablist" aria-label="Clients views">
          <button
            aria-selected={activeTab === "clients"}
            className={`logs-tab ${activeTab === "clients" ? "is-active" : ""}`}
            onClick={() => {
              setActiveTab("clients");
              void Promise.all([loadClients(), loadAllGrants()]);
            }}
            role="tab"
            type="button"
          >
            Clients
            <span className="logs-tab-count">{clients.length}</span>
          </button>
          <button
            aria-selected={activeTab === "grants"}
            className={`logs-tab ${activeTab === "grants" ? "is-active" : ""}`}
            onClick={() => {
              setActiveTab("grants");
              void loadAllGrants();
            }}
            role="tab"
            type="button"
          >
            OAuth Grants
            <span className="logs-tab-count">{allGrants.length}</span>
          </button>
        </div>

        <div className="logs-tabbar-right">
          {activeTab === "clients" ? (
            <button className="primary-action logs-compact-btn" onClick={openCreateModal} type="button">
              + Create Client
            </button>
          ) : (
            <button
              className="secondary-action logs-compact-btn"
              disabled={grantsLoading}
              onClick={() => void loadAllGrants()}
              type="button"
            >
              {grantsLoading ? "Refreshing..." : "Refresh"}
            </button>
          )}
        </div>
      </div>

      {activeTab === "clients" ? (
        <div className="logs-calls-pane">
          <div className="clients-pane-toolbar">
            <input
              aria-label="Search MCP clients"
              className="table-filter compact-filter clients-search-input"
              onChange={(e) => setClientSearch(e.target.value)}
              placeholder="Search clients, OAuth client IDs, groups, or servers..."
              value={clientSearch}
            />
          </div>

          {clientsLoading && clients.length === 0 ? (
            <p className="empty-inline">Loading MCP clients...</p>
          ) : filteredClients.length === 0 ? (
            <p className="empty-inline">
              {clients.length === 0
                ? "No MCP clients configured yet. Create a client to issue a scoped Bearer token or OAuth 2.1 credentials."
                : "No clients match your search filter."}
            </p>
          ) : (
            <div className="logs-subtable-wrap">
              <table className="data-table compact-table">
                <thead>
                  <tr>
                    <th>Client</th>
                    <th>Access</th>
                    <th>Auth</th>
                    <th style={{ width: 170 }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredClients.map((client) => {
                    const hasAll = client.allow_list.includes("*");
                    const isDeleting = busyKey === `delete:${client.name}`;
                    const isSelected = managedClientName === client.name;
                    const activeGrantCount = grantsLoaded
                      ? (activeGrantsByClient.get(client.name) ?? 0)
                      : client.oauth_active_tokens;
                    return (
                      <tr
                        className={`logs-row ${isSelected ? "is-selected" : ""}`}
                        key={client.name}
                        onClick={() => openManageDrawer(client, "access")}
                      >
                        <td>
                          <div className="table-primary">{client.name}</div>
                          <div className="table-secondary">{client.description || "No description"}</div>
                        </td>
                        <td>
                          <div className="clients-allow-chips">
                            {hasAll ? (
                              <span className="status-badge status-good">All Servers (*)</span>
                            ) : client.allow_list.length === 0 ? (
                              <span className="status-badge status-muted">No servers allowed</span>
                            ) : (
                              client.allow_list.map((entry) => {
                                const isGroup = entry.startsWith(GROUP_ALLOW_PREFIX);
                                return (
                                  <code
                                    className={isGroup ? "clients-group-chip" : "clients-server-chip"}
                                    key={entry}
                                    title={
                                      isGroup
                                        ? "Dynamic Tool Group binding (auto-expands servers on each request)"
                                        : "Direct MCP server allow-list entry"
                                    }
                                  >
                                    {entry}
                                  </code>
                                );
                              })
                            )}
                          </div>
                          {!hasAll && client.resolved_servers && client.resolved_servers.length > 0 ? (
                            <div className="table-secondary clients-resolved-line">
                              Effective servers: <code>{client.resolved_servers.join(", ")}</code>
                            </div>
                          ) : null}
                        </td>
                        <td>
                          <div className="clients-auth-badges">
                            <span className="clients-auth-pill" title={`Static Bearer token ${client.token_preview}`}>
                              Bearer <code>{client.token_preview || "••••"}</code>
                            </span>
                            {client.oauth_enabled ? (
                              <button
                                className="clients-oauth-badge-btn"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  openManageDrawer(client, activeGrantCount > 0 ? "grants" : "credentials");
                                }}
                                title="Inspect OAuth 2.1 settings and active grants"
                                type="button"
                              >
                                <span className="status-badge status-good">
                                  {activeGrantCount > 0
                                    ? `OAuth · ${activeGrantCount} ${activeGrantCount === 1 ? "grant" : "grants"}`
                                    : "OAuth · ready"}
                                </span>
                              </button>
                            ) : (
                              <span className="table-secondary clients-oauth-off">OAuth: Off</span>
                            )}
                          </div>
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          <div className="row-actions">
                            <button
                              className="secondary-action logs-compact-btn"
                              disabled={isDeleting}
                              onClick={() => openManageDrawer(client, "access")}
                              type="button"
                            >
                              Manage
                            </button>
                            <button
                              className="danger-action logs-compact-btn"
                              disabled={isDeleting}
                              onClick={() => void handleDeleteClient(client)}
                              type="button"
                            >
                              Delete
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : (
        <GlobalGrantsTab
          busyKey={busyKey}
          clients={clients}
          grants={filteredGrants}
          loading={grantsLoading}
          onOpenClientGrants={(owner) => openManageDrawer(owner, "grants")}
          onRevokeGrant={(grant) => void handleRevokeSingleGrant(grant)}
          onSearchChange={setGrantSearch}
          search={grantSearch}
          totalGrants={allGrants.length}
        />
      )}

      {managedClient ? (
        <div
          className="logs-drawer-backdrop"
          onClick={() => setManagedClientName(null)}
          role="presentation"
        >
          <aside
            aria-label={`Manage client ${managedClient.name}`}
            className="logs-drawer clients-manage-drawer"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="logs-drawer-head">
              <div>
                <div className="logs-drawer-title-row">
                  <h3>{managedClient.name}</h3>
                  {managedClient.oauth_enabled ? (
                    <span className="status-badge status-good">OAuth 2.1</span>
                  ) : null}
                </div>
                <p className="table-secondary" style={{ margin: "2px 0 0" }}>
                  {managedClient.description || "No description"} · Updated {formatShortDate(managedClient.updated_at)}
                </p>
              </div>
              <button
                aria-label="Close client drawer"
                className="secondary-action logs-compact-btn"
                onClick={() => setManagedClientName(null)}
                type="button"
              >
                Close (Esc)
              </button>
            </div>

            <div className="logs-drawer-tabs" role="tablist" aria-label="Client management tabs">
              <button
                aria-selected={drawerTab === "access"}
                className={`logs-tab ${drawerTab === "access" ? "is-active" : ""}`}
                onClick={() => setDrawerTab("access")}
                role="tab"
                type="button"
              >
                Access
              </button>
              <button
                aria-selected={drawerTab === "credentials"}
                className={`logs-tab ${drawerTab === "credentials" ? "is-active" : ""}`}
                onClick={() => setDrawerTab("credentials")}
                role="tab"
                type="button"
              >
                Credentials
              </button>
              <button
                aria-selected={drawerTab === "grants"}
                className={`logs-tab ${drawerTab === "grants" ? "is-active" : ""}`}
                onClick={() => {
                  setDrawerTab("grants");
                  void loadAllGrants();
                }}
                role="tab"
                type="button"
              >
                Grants
                <span className="logs-tab-count">{managedClientGrants.length}</span>
              </button>
            </div>

            <div className="logs-drawer-body">
              {drawerTab === "access" ? (
                <div className="clients-drawer-section">
                  <label className="form-field">
                    <span>Description</span>
                    <input
                      className="table-filter form-input"
                      onChange={(e) =>
                        setAccessForm((prev) => ({ ...prev, description: e.target.value }))
                      }
                      placeholder="Development agent with access to selected MCP servers"
                      value={accessForm.description}
                    />
                  </label>

                  <ClientAclPicker
                    allowAll={accessForm.allowAll}
                    emptyServersMessage="No MCP servers registered yet."
                    groupChoices={drawerGroupChoices}
                    onAllowAllChange={(checked) =>
                      setAccessForm((prev) => ({ ...prev, allowAll: checked }))
                    }
                    onToggleGroup={(groupName) =>
                      setAccessForm((prev) => ({
                        ...prev,
                        selectedGroups: prev.selectedGroups.includes(groupName)
                          ? prev.selectedGroups.filter((g) => g !== groupName)
                          : [...prev.selectedGroups, groupName],
                      }))
                    }
                    onToggleServer={(serverName) =>
                      setAccessForm((prev) => ({
                        ...prev,
                        selectedServers: prev.selectedServers.includes(serverName)
                          ? prev.selectedServers.filter((s) => s !== serverName)
                          : [...prev.selectedServers, serverName],
                      }))
                    }
                    selectedGroups={accessForm.selectedGroups}
                    selectedServers={accessForm.selectedServers}
                    serverChoices={drawerServerChoices}
                    toolGroups={toolGroups}
                  />

                  {accessError ? <p className="form-error">{accessError}</p> : null}

                  <div className="clients-drawer-actions">
                    <button
                      className="danger-action"
                      disabled={busyKey === `delete:${managedClient.name}`}
                      onClick={() => void handleDeleteClient(managedClient)}
                      type="button"
                    >
                      Delete Client
                    </button>
                    <button
                      className="primary-action"
                      disabled={accessSaving}
                      onClick={() => void handleSaveAccess()}
                      type="button"
                    >
                      {accessSaving ? "Saving..." : "Save Access"}
                    </button>
                  </div>
                </div>
              ) : drawerTab === "credentials" ? (
                <ClientCredentialsTab
                  activeBearerReveal={activeBearerReveal}
                  activeGrantCount={managedClientGrants.length}
                  activeMcpUrl={activeMcpUrl}
                  activeOAuthMetadataUrl={activeOAuthMetadataUrl}
                  activeOAuthReveal={activeOAuthReveal}
                  baseOrigin={baseOrigin}
                  bearerConfigJSON={bearerConfigJSON}
                  busyKey={busyKey}
                  client={managedClient}
                  connectExplain={connectExplain}
                  connectMode={connectMode}
                  connectOriginInput={connectOriginInput}
                  connectTarget={connectTarget}
                  effectiveConnectOrigin={effectiveConnectOrigin}
                  knownOrigins={knownOrigins}
                  newSecretLabel={newSecretLabel}
                  oauthBusy={oauthBusy}
                  oauthError={oauthError}
                  oauthRedirectText={oauthRedirectText}
                  onAddOAuthSecret={() => void handleAddOAuthSecret()}
                  onConnectExplainChange={setConnectExplain}
                  onConnectModeChange={setConnectMode}
                  onConnectOriginInputChange={setConnectOriginInput}
                  onConnectTargetChange={setConnectTarget}
                  onDeleteOAuthSecret={(id, preview, label) =>
                    void handleDeleteOAuthSecret(id, preview, label)
                  }
                  onDisableOAuth={() => void handleDisableOAuth()}
                  onDismissBearerReveal={() => setIssuedBearer(null)}
                  onDismissOAuthReveal={() => setIssuedOAuth(null)}
                  onNewSecretLabelChange={setNewSecretLabel}
                  onOAuthRedirectTextChange={setOAuthRedirectText}
                  onOpenGrantsTab={() => {
                    setDrawerTab("grants");
                    void loadAllGrants();
                  }}
                  onRotateBearerToken={() => void handleRotateBearerToken(managedClient)}
                  onSaveCurrentOrigin={handleSaveCurrentOrigin}
                  onSaveOAuth={(rotate) => void handleSaveOAuth(rotate)}
                  onSelectConnectOrigin={selectConnectOrigin}
                  toolGroups={toolGroups}
                />
              ) : (
                <ClientGrantsPanel
                  busyKey={busyKey}
                  client={managedClient}
                  grants={managedClientGrants}
                  loading={grantsLoading}
                  onRefresh={() => void loadAllGrants()}
                  onRevokeAll={() => void handleRevokeAllClientGrants(managedClient.name)}
                  onRevokeGrant={(grant) => void handleRevokeSingleGrant(grant)}
                />
              )}
            </div>
          </aside>
        </div>
      ) : null}

      {createOpen ? (
        <ClientCreateModal
          creating={creating}
          error={createError}
          form={createForm}
          groupNames={allGroupNames}
          onChange={setCreateForm}
          onClose={() => setCreateOpen(false)}
          onSubmit={() => void handleCreateSubmit()}
          serverNames={registeredServerNames}
          toolGroups={toolGroups}
        />
      ) : null}
    </section>
  );
}
