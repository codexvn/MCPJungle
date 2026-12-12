import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import type {
  DashboardMcpClient,
  DashboardMcpClientWithToken,
  DashboardServer,
  DashboardToolGroup,
} from "@/lib/types";
import { CopyButton } from "./CopyButton";
import { SectionCard } from "./SectionCard";

const GROUP_ALLOW_PREFIX = "group:";

function formatShortDate(iso?: string) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString([], { hour12: false });
}

interface ClientFormState {
  mode: "create" | "edit";
  name: string;
  description: string;
  allowAll: boolean;
  selectedGroups: string[];
  selectedServers: string[];
  customServerInput: string;
  customToken: string;
}

function createEmptyClientForm(): ClientFormState {
  return {
    mode: "create",
    name: "",
    description: "",
    allowAll: false,
    selectedGroups: [],
    selectedServers: [],
    customServerInput: "",
    customToken: "",
  };
}

export function ClientsSection({
  servers,
  toolGroups,
  primaryEndpoint,
  onFeedback,
}: {
  servers: DashboardServer[];
  toolGroups: DashboardToolGroup[];
  primaryEndpoint: string;
  onFeedback: (tone: "success" | "error", message: string) => void;
}) {
  const [clients, setClients] = useState<DashboardMcpClient[]>([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState("");
  const [modalOpen, setModalOpen] = useState(false);
  const [form, setForm] = useState<ClientFormState>(createEmptyClientForm());
  const [formError, setFormError] = useState("");
  const [saving, setSaving] = useState(false);
  const [busyClient, setBusyClient] = useState<string | null>(null);

  // One-time revealed token after creation or rotation
  const [issuedClient, setIssuedClient] = useState<DashboardMcpClientWithToken | null>(null);
  const [snippetMode, setSnippetMode] = useState<"discovery" | "eager" | "group">("discovery");
  const [snippetGroup, setSnippetGroup] = useState<string>("");

  const loadClients = useCallback(async () => {
    setLoading(true);
    try {
      const resp = await api.clients();
      setClients(resp.clients ?? []);
    } catch (err) {
      onFeedback("error", err instanceof Error ? err.message : "Failed to load MCP clients");
    } finally {
      setLoading(false);
    }
  }, [onFeedback]);

  useEffect(() => {
    void loadClients();
  }, [loadClients]);

  useEffect(() => {
    if (!snippetGroup && toolGroups.length > 0) {
      setSnippetGroup(toolGroups[0].name);
    }
  }, [toolGroups, snippetGroup]);

  const registeredServerNames = useMemo(
    () => servers.map((s) => s.name).sort(),
    [servers],
  );

  const filteredClients = useMemo(() => {
    const term = filter.trim().toLowerCase();
    if (!term) return clients;
    return clients.filter(
      (c) =>
        c.name.toLowerCase().includes(term) ||
        c.description.toLowerCase().includes(term) ||
        c.allow_list.some((s) => s.toLowerCase().includes(term)) ||
        (c.resolved_servers ?? []).some((s) => s.toLowerCase().includes(term)),
    );
  }, [clients, filter]);

  const allServerChoices = useMemo(() => {
    const merged = new Set<string>(registeredServerNames);
    for (const s of form.selectedServers) {
      if (s !== "*" && !s.startsWith(GROUP_ALLOW_PREFIX)) merged.add(s);
    }
    return Array.from(merged).sort();
  }, [registeredServerNames, form.selectedServers]);

  const allGroupChoices = useMemo(() => {
    const merged = new Set<string>(toolGroups.map((g) => g.name));
    for (const g of form.selectedGroups) {
      if (g) merged.add(g);
    }
    return Array.from(merged).sort();
  }, [toolGroups, form.selectedGroups]);

  function openCreateModal() {
    setForm(createEmptyClientForm());
    setFormError("");
    setModalOpen(true);
  }

  function openEditModal(client: DashboardMcpClient) {
    const allowAll = client.allow_list.includes("*");
    const groups: string[] = [];
    const specific: string[] = [];
    for (const entry of client.allow_list) {
      if (entry === "*") continue;
      if (entry.startsWith(GROUP_ALLOW_PREFIX)) {
        const gName = entry.slice(GROUP_ALLOW_PREFIX.length).trim();
        if (gName && !groups.includes(gName)) groups.push(gName);
      } else if (!specific.includes(entry)) {
        specific.push(entry);
      }
    }
    setForm({
      mode: "edit",
      name: client.name,
      description: client.description || "",
      allowAll,
      selectedGroups: groups,
      selectedServers: specific,
      customServerInput: "",
      customToken: "",
    });
    setFormError("");
    setModalOpen(true);
  }

  function toggleGroupInForm(groupName: string) {
    setForm((prev) => {
      const exists = prev.selectedGroups.includes(groupName);
      return {
        ...prev,
        selectedGroups: exists
          ? prev.selectedGroups.filter((g) => g !== groupName)
          : [...prev.selectedGroups, groupName],
      };
    });
  }

  function toggleServerInForm(serverName: string) {
    setForm((prev) => {
      const exists = prev.selectedServers.includes(serverName);
      return {
        ...prev,
        selectedServers: exists
          ? prev.selectedServers.filter((s) => s !== serverName)
          : [...prev.selectedServers, serverName],
      };
    });
  }

  function addCustomServer() {
    const name = form.customServerInput.trim();
    if (!name) return;
    if (name === "*") {
      setForm((prev) => ({ ...prev, allowAll: true, customServerInput: "" }));
      return;
    }
    if (name.startsWith(GROUP_ALLOW_PREFIX)) {
      const gName = name.slice(GROUP_ALLOW_PREFIX.length).trim();
      if (!gName) return;
      setForm((prev) => ({
        ...prev,
        selectedGroups: prev.selectedGroups.includes(gName)
          ? prev.selectedGroups
          : [...prev.selectedGroups, gName],
        customServerInput: "",
      }));
      return;
    }
    setForm((prev) => ({
      ...prev,
      selectedServers: prev.selectedServers.includes(name)
        ? prev.selectedServers
        : [...prev.selectedServers, name],
      customServerInput: "",
    }));
  }

  function focusSnippetForClient(client: DashboardMcpClientWithToken) {
    const boundGroups = client.allow_list
      .filter((e) => e.startsWith(GROUP_ALLOW_PREFIX))
      .map((e) => e.slice(GROUP_ALLOW_PREFIX.length).trim())
      .filter(Boolean);
    if (boundGroups.length === 1) {
      setSnippetMode("group");
      setSnippetGroup(boundGroups[0]);
    } else {
      setSnippetMode("discovery");
    }
  }

  async function handleSubmit() {
    const name = form.name.trim();
    if (!name) {
      setFormError("Client name is required.");
      return;
    }

    const allowList = form.allowAll
      ? ["*"]
      : [
          ...form.selectedGroups.map((g) => `${GROUP_ALLOW_PREFIX}${g}`),
          ...form.selectedServers,
        ];
    setFormError("");
    setSaving(true);
    try {
      if (form.mode === "create") {
        const created = await api.createClient({
          name,
          description: form.description.trim(),
          allow_list: allowList,
          access_token: form.customToken.trim() || undefined,
        });
        setModalOpen(false);
        setIssuedClient(created);
        focusSnippetForClient(created);
        onFeedback("success", `MCP client "${created.name}" created.`);
      } else {
        await api.updateClient(name, {
          description: form.description.trim(),
          allow_list: allowList,
        });
        setModalOpen(false);
        onFeedback("success", `MCP client "${name}" updated.`);
      }
      await loadClients();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to save client";
      setFormError(msg);
      onFeedback("error", msg);
    } finally {
      setSaving(false);
    }
  }

  async function handleRotateToken(client: DashboardMcpClient) {
    const confirmed = window.confirm(
      `Rotate access token for "${client.name}"? The existing token will be revoked immediately.`,
    );
    if (!confirmed) return;
    setBusyClient(client.name);
    try {
      const rotated = await api.rotateClientToken(client.name);
      setIssuedClient(rotated);
      focusSnippetForClient(rotated);
      onFeedback("success", `Access token rotated for "${client.name}".`);
      await loadClients();
    } catch (err) {
      onFeedback("error", err instanceof Error ? err.message : "Failed to rotate token");
    } finally {
      setBusyClient(null);
    }
  }

  async function handleDeleteClient(client: DashboardMcpClient) {
    const confirmed = window.confirm(
      `Delete MCP client "${client.name}"? Its token will be revoked immediately.`,
    );
    if (!confirmed) return;
    setBusyClient(client.name);
    try {
      await api.deleteClient(client.name);
      if (issuedClient?.name === client.name) {
        setIssuedClient(null);
      }
      onFeedback("success", `MCP client "${client.name}" deleted.`);
      await loadClients();
    } catch (err) {
      onFeedback("error", err instanceof Error ? err.message : "Failed to delete client");
    } finally {
      setBusyClient(null);
    }
  }

  const baseOrigin = useMemo(() => {
    try {
      return new URL(primaryEndpoint).origin;
    } catch {
      return window.location.origin;
    }
  }, [primaryEndpoint]);

  const issuedEndpointUrl = useMemo(() => {
    if (snippetMode === "group" && snippetGroup) {
      return `${baseOrigin}/v0/groups/${encodeURIComponent(snippetGroup)}/mcp?mode=discovery`;
    }
    if (snippetMode === "discovery") {
      return `${baseOrigin}/mcp?mode=discovery`;
    }
    return `${baseOrigin}/mcp`;
  }, [baseOrigin, snippetMode, snippetGroup]);

  const issuedConfigJSON = useMemo(() => {
    if (!issuedClient) return "";
    return JSON.stringify(
      {
        mcpServers: {
          mcpjungle: {
            url: issuedEndpointUrl,
            headers: {
              Authorization: `Bearer ${issuedClient.access_token}`,
            },
          },
        },
      },
      null,
      2,
    );
  }, [issuedClient, issuedEndpointUrl]);

  return (
    <>
      {issuedClient ? (
        <section className="panel clients-token-banner">
          <div className="clients-token-banner-head">
            <div>
              <p className="panel-label">One-time credential</p>
              <h3>Access token for {issuedClient.name}</h3>
              <p className="table-secondary">
                Copy this token now. For security, plaintext tokens are not shown again after you dismiss this card.
              </p>
            </div>
            <button
              className="secondary-action"
              onClick={() => setIssuedClient(null)}
              type="button"
            >
              Dismiss
            </button>
          </div>

          <div className="clients-token-row">
            <code>{issuedClient.access_token}</code>
            <CopyButton
              ariaLabel="Copy access token"
              title="Copy access token"
              value={issuedClient.access_token}
            />
          </div>

          <div className="clients-snippet-controls">
            <div className="logs-view-toggle" role="group" aria-label="Client endpoint template">
              <button
                aria-pressed={snippetMode === "discovery"}
                className={`logs-view-toggle-btn ${snippetMode === "discovery" ? "is-active" : ""}`}
                onClick={() => setSnippetMode("discovery")}
                type="button"
              >
                Discovery (/mcp?mode=discovery)
              </button>
              <button
                aria-pressed={snippetMode === "eager"}
                className={`logs-view-toggle-btn ${snippetMode === "eager" ? "is-active" : ""}`}
                onClick={() => setSnippetMode("eager")}
                type="button"
              >
                Eager (/mcp)
              </button>
              {toolGroups.length > 0 ? (
                <button
                  aria-pressed={snippetMode === "group"}
                  className={`logs-view-toggle-btn ${snippetMode === "group" ? "is-active" : ""}`}
                  onClick={() => setSnippetMode("group")}
                  type="button"
                >
                  Tool Group Discovery
                </button>
              ) : null}
            </div>

            {snippetMode === "group" && toolGroups.length > 0 ? (
              <select
                aria-label="Tool group for snippet"
                className="table-filter compact-filter compact-select"
                onChange={(e) => setSnippetGroup(e.target.value)}
                value={snippetGroup}
              >
                {toolGroups.map((g) => (
                  <option key={g.name} value={g.name}>
                    {g.name}
                  </option>
                ))}
              </select>
            ) : null}

            <CopyButton
              ariaLabel="Copy MCP client config JSON"
              title="Copy MCP client config JSON"
              value={issuedConfigJSON}
            />
          </div>

          <pre className="schema-code clients-snippet-code">
            <code>{issuedConfigJSON}</code>
          </pre>
        </section>
      ) : null}

      <SectionCard
        title="MCP Clients"
        subtitle="Manage AI client credentials and server access allow-lists"
        action={
          <div className="toolbar-cluster">
            <input
              className="table-filter compact-filter"
              onChange={(e) => setFilter(e.target.value)}
              placeholder="Search clients or servers"
              value={filter}
            />
            <button className="primary-action" onClick={openCreateModal} type="button">
              + Create Client
            </button>
          </div>
        }
      >
        {loading && clients.length === 0 ? (
          <p className="empty-inline">Loading MCP clients...</p>
        ) : filteredClients.length === 0 ? (
          <p className="empty-inline">
            {clients.length === 0
              ? "No MCP clients configured yet. Create a client to issue a scoped Bearer token for your AI agent."
              : "No clients match your search filter."}
          </p>
        ) : (
          <div className="tools-table-wrap">
            <table className="data-table compact-table">
              <thead>
                <tr>
                  <th>Client</th>
                  <th>Allowed Servers</th>
                  <th>Token</th>
                  <th>Updated</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredClients.map((client) => {
                  const hasAll = client.allow_list.includes("*");
                  const isRowBusy = busyClient === client.name;
                  return (
                    <tr key={client.name}>
                      <td>
                        <div className="table-primary">{client.name}</div>
                        <div className="table-secondary">
                          {client.description || "No description"}
                        </div>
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
                        <code>{client.token_preview || "••••••••"}</code>
                      </td>
                      <td className="mono-num">{formatShortDate(client.updated_at)}</td>
                      <td>
                        <div className="row-actions">
                          <button
                            className="secondary-action"
                            disabled={isRowBusy}
                            onClick={() => openEditModal(client)}
                            type="button"
                          >
                            Edit ACL
                          </button>
                          <button
                            className="secondary-action"
                            disabled={isRowBusy}
                            onClick={() => void handleRotateToken(client)}
                            type="button"
                          >
                            Rotate Token
                          </button>
                          <button
                            className="danger-action"
                            disabled={isRowBusy}
                            onClick={() => void handleDeleteClient(client)}
                            type="button"
                          >
                            Revoke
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
      </SectionCard>

      {modalOpen ? (
        <div className="modal-backdrop" onClick={() => setModalOpen(false)} role="presentation">
          <section className="modal-panel" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div>
                <p className="panel-label">MCP Clients</p>
                <h2>{form.mode === "create" ? "Create MCP Client" : `Edit Client: ${form.name}`}</h2>
              </div>
              <button
                className="secondary-action"
                onClick={() => setModalOpen(false)}
                type="button"
              >
                Close
              </button>
            </div>

            <div className="modal-form">
              <label className="form-field">
                <span>Client name</span>
                <input
                  className="table-filter form-input"
                  disabled={form.mode === "edit"}
                  onChange={(e) => setForm((prev) => ({ ...prev, name: e.target.value }))}
                  placeholder="gemini-dev"
                  value={form.name}
                />
              </label>

              <label className="form-field">
                <span>Description</span>
                <input
                  className="table-filter form-input"
                  onChange={(e) => setForm((prev) => ({ ...prev, description: e.target.value }))}
                  placeholder="Development agent with access to selected MCP servers"
                  value={form.description}
                />
              </label>

              {form.mode === "create" ? (
                <label className="form-field">
                  <span>Custom access token (optional)</span>
                  <input
                    className="table-filter form-input"
                    onChange={(e) => setForm((prev) => ({ ...prev, customToken: e.target.value }))}
                    placeholder="Leave blank to auto-generate a secure random token"
                    type="password"
                    value={form.customToken}
                  />
                </label>
              ) : null}

              <div className="form-field">
                <span>Server Access Allow-List</span>
                <label className="clients-checkbox-row clients-allow-all-box">
                  <input
                    checked={form.allowAll}
                    onChange={(e) =>
                      setForm((prev) => ({ ...prev, allowAll: e.target.checked }))
                    }
                    type="checkbox"
                  />
                  <span>
                    <strong>Allow all MCP servers (*)</strong> — grants access to all current and future registered servers.
                  </span>
                </label>

                {!form.allowAll ? (
                  <>
                    {allGroupChoices.length > 0 ? (
                      <div className="clients-acl-subsection">
                        <div className="clients-acl-subhead">
                          <strong>Dynamic Tool Group Bindings (group:&lt;name&gt;)</strong>
                          <span className="table-secondary">
                            Auto-follows servers referenced by bound groups on every request
                          </span>
                        </div>
                        <div className="clients-server-grid">
                          {allGroupChoices.map((groupName) => {
                            const checked = form.selectedGroups.includes(groupName);
                            const grp = toolGroups.find((g) => g.name === groupName);
                            return (
                              <label
                                className={`clients-checkbox-row clients-server-option clients-group-option ${checked ? "is-checked" : ""}`}
                                key={groupName}
                                title={
                                  grp
                                    ? `${grp.tool_count} tools across group "${groupName}"`
                                    : `Dynamic binding group:${groupName}`
                                }
                              >
                                <input
                                  checked={checked}
                                  onChange={() => toggleGroupInForm(groupName)}
                                  type="checkbox"
                                />
                                <code>{`${GROUP_ALLOW_PREFIX}${groupName}`}</code>
                              </label>
                            );
                          })}
                        </div>
                      </div>
                    ) : null}

                    <div className="clients-acl-subsection">
                      <div className="clients-acl-subhead">
                        <strong>Direct MCP Servers</strong>
                        <span className="table-secondary">Explicit server names</span>
                      </div>
                      {allServerChoices.length > 0 ? (
                        <div className="clients-server-grid">
                          {allServerChoices.map((srv) => {
                            const checked = form.selectedServers.includes(srv);
                            return (
                              <label
                                className={`clients-checkbox-row clients-server-option ${checked ? "is-checked" : ""}`}
                                key={srv}
                              >
                                <input
                                  checked={checked}
                                  onChange={() => toggleServerInForm(srv)}
                                  type="checkbox"
                                />
                                <code>{srv}</code>
                              </label>
                            );
                          })}
                        </div>
                      ) : (
                        <p className="empty-inline">
                          No servers registered yet. Add a server name or <code>group:&lt;name&gt;</code> below.
                        </p>
                      )}
                    </div>

                    <div className="clients-custom-add">
                      <input
                        className="table-filter form-input"
                        onChange={(e) =>
                          setForm((prev) => ({ ...prev, customServerInput: e.target.value }))
                        }
                        onKeyDown={(e) => {
                          if (e.key === "Enter") {
                            e.preventDefault();
                            addCustomServer();
                          }
                        }}
                        placeholder="Add server name or group:<name>..."
                        value={form.customServerInput}
                      />
                      <button
                        className="secondary-action"
                        onClick={addCustomServer}
                        type="button"
                      >
                        Add
                      </button>
                    </div>
                  </>
                ) : null}
              </div>

              {formError ? <p className="form-error">{formError}</p> : null}
            </div>

            <div className="modal-footer">
              <button
                className="secondary-action"
                onClick={() => setModalOpen(false)}
                type="button"
              >
                Cancel
              </button>
              <button
                className="primary-action"
                disabled={saving}
                onClick={() => void handleSubmit()}
                type="button"
              >
                {saving
                  ? "Saving..."
                  : form.mode === "create"
                    ? "Create Client"
                    : "Save Changes"}
              </button>
            </div>
          </section>
        </div>
      ) : null}
    </>
  );
}
