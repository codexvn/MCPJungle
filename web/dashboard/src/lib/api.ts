import type {
  DashboardAuthStatusResponse,
  DashboardCreateClientInput,
  DashboardCreateToolGroupInput,
  DashboardDiagnosticsResponse,
  DashboardLogArchiveFile,
  DashboardLogArchivesResponse,
  DashboardLogListResponse,
  DashboardMcpClient,
  DashboardMcpClientOAuthResponse,
  DashboardMcpClientsResponse,
  DashboardMcpClientWithToken,
  DashboardOAuthGrantsResponse,
  DashboardOAuthSessionResponse,
  DashboardOverviewResponse,
  DashboardPromptsResponse,
  DashboardProvisionClientOAuthInput,
  DashboardRegisterServerInput,
  DashboardRegisterServerResponse,
  DashboardResourcesResponse,
  DashboardServersResponse,
  DashboardSessionsResponse,
  DashboardSyncAllServersResponse,
  DashboardSyncStatusResponse,
  DashboardToolCallDetail,
  DashboardToolGroupsResponse,
  DashboardToolSyncResponse,
  DashboardToolsResponse,
  DashboardUpdateClientInput,
  DashboardUpdateToolGroupInput,
} from "./types";

export interface DashboardLogQueryParams {
  q?: string;
  status?: string;
  server?: string;
  tool?: string;
  group?: string;
  client?: string;
  ip?: string;
  ua?: string;
  session_id?: string;
  id?: number;
  page?: number;
  page_size?: number;
  sort?: "asc" | "desc";
  format?: "jsonl" | "parquet";
  archive?: string;
}

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null) {
  unauthorizedHandler = handler;
}

export function notifyUnauthorized() {
  if (unauthorizedHandler) {
    unauthorizedHandler();
  }
}

function buildLogSearchParams(params?: DashboardLogQueryParams): string {
  const qs = new URLSearchParams();
  if (!params) {
    return "";
  }
  if (params.q) qs.set("q", params.q);
  if (params.status) qs.set("status", params.status);
  if (params.server) qs.set("server", params.server);
  if (params.tool) qs.set("tool", params.tool);
  if (params.group) qs.set("group", params.group);
  if (params.client) qs.set("client", params.client);
  if (params.ip) qs.set("ip", params.ip);
  if (params.ua) qs.set("ua", params.ua);
  if (params.session_id) qs.set("session_id", params.session_id);
  if (params.id && params.id > 0) qs.set("id", String(params.id));
  if (params.page && params.page > 0) qs.set("page", String(params.page));
  if (params.page_size && params.page_size > 0) qs.set("page_size", String(params.page_size));
  if (params.sort) qs.set("sort", params.sort);
  if (params.format) qs.set("format", params.format);
  if (params.archive) qs.set("archive", params.archive);
  const str = qs.toString();
  return str ? `?${str}` : "";
}

async function requestJSON<T>(
  path: string,
  init?: RequestInit,
  options?: { skipUnauthorizedHandler?: boolean },
): Promise<T> {
  const response = await fetch(path, {
    credentials: "same-origin",
    ...init,
    headers: {
      Accept: "application/json",
      ...(init?.headers ?? {}),
    },
  });
  if (!response.ok) {
    let message = `Request failed: ${response.status}`;
    try {
      const payload = (await response.json()) as { error?: string };
      if (payload.error) {
        message = payload.error;
      }
    } catch {
      // keep the fallback message
    }
    if (response.status === 401 && !options?.skipUnauthorizedHandler && unauthorizedHandler) {
      unauthorizedHandler();
    }
    throw new ApiError(message, response.status);
  }
  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

export const api = {
  authStatus: () =>
    requestJSON<DashboardAuthStatusResponse>("/api/dashboard/auth/status", undefined, {
      skipUnauthorizedHandler: true,
    }),
  authLogin: (token: string) =>
    requestJSON<DashboardAuthStatusResponse>(
      "/api/dashboard/auth/login",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
      },
      { skipUnauthorizedHandler: true },
    ),
  authLogout: () =>
    requestJSON<{ authenticated: boolean }>(
      "/api/dashboard/auth/logout",
      { method: "POST" },
      { skipUnauthorizedHandler: true },
    ),
  overview: () => requestJSON<DashboardOverviewResponse>("/api/dashboard/overview"),
  servers: () => requestJSON<DashboardServersResponse>("/api/dashboard/servers"),
  tools: () => requestJSON<DashboardToolsResponse>("/api/dashboard/tools"),
  toolGroups: () => requestJSON<DashboardToolGroupsResponse>("/api/dashboard/tool-groups"),
  prompts: () => requestJSON<DashboardPromptsResponse>("/api/dashboard/prompts"),
  resources: () => requestJSON<DashboardResourcesResponse>("/api/dashboard/resources"),
  diagnostics: () => requestJSON<DashboardDiagnosticsResponse>("/api/dashboard/diagnostics"),
  clients: () => requestJSON<DashboardMcpClientsResponse>("/api/dashboard/clients"),
  createClient: (body: DashboardCreateClientInput) =>
    requestJSON<DashboardMcpClientWithToken>("/api/dashboard/clients", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  updateClient: (name: string, body: DashboardUpdateClientInput) =>
    requestJSON<DashboardMcpClient>(`/api/dashboard/clients/${encodeURIComponent(name)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  rotateClientToken: (name: string, accessToken?: string) =>
    requestJSON<DashboardMcpClientWithToken>(
      `/api/dashboard/clients/${encodeURIComponent(name)}/rotate-token`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(accessToken ? { access_token: accessToken } : {}),
      },
    ),
  provisionClientOAuth: (name: string, body: DashboardProvisionClientOAuthInput = {}) =>
    requestJSON<DashboardMcpClientOAuthResponse>(
      `/api/dashboard/clients/${encodeURIComponent(name)}/oauth`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      },
    ),
  disableClientOAuth: (name: string) =>
    requestJSON<DashboardMcpClient>(
      `/api/dashboard/clients/${encodeURIComponent(name)}/oauth`,
      {
        method: "DELETE",
      },
    ),
  createClientOAuthSecret: (name: string, label?: string) =>
    requestJSON<DashboardMcpClientOAuthResponse>(
      `/api/dashboard/clients/${encodeURIComponent(name)}/oauth/secrets`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(label ? { label } : {}),
      },
    ),
  deleteClientOAuthSecret: (name: string, secretId: number) =>
    requestJSON<DashboardMcpClient>(
      `/api/dashboard/clients/${encodeURIComponent(name)}/oauth/secrets/${encodeURIComponent(String(secretId))}`,
      {
        method: "DELETE",
      },
    ),
  revokeClientOAuthTokens: (name: string) =>
    requestJSON<{ revoked: number }>(
      `/api/dashboard/clients/${encodeURIComponent(name)}/oauth/revoke-tokens`,
      {
        method: "POST",
      },
    ),
  oauthGrants: () =>
    requestJSON<DashboardOAuthGrantsResponse>("/api/dashboard/oauth/grants"),
  clientOAuthGrants: (name: string) =>
    requestJSON<DashboardOAuthGrantsResponse>(
      `/api/dashboard/clients/${encodeURIComponent(name)}/oauth/grants`,
    ),
  revokeClientOAuthGrant: (name: string, familyId: string) =>
    requestJSON<{ revoked: number; family_id: string }>(
      `/api/dashboard/clients/${encodeURIComponent(name)}/oauth/grants/${encodeURIComponent(familyId)}`,
      {
        method: "DELETE",
      },
    ),
  deleteClient: (name: string) =>
    requestJSON<void>(`/api/dashboard/clients/${encodeURIComponent(name)}`, {
      method: "DELETE",
    }),
  registerServer: (body: DashboardRegisterServerInput) =>
    requestJSON<DashboardRegisterServerResponse>("/api/dashboard/servers", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  getOAuthSession: (sessionID: string) =>
    requestJSON<DashboardOAuthSessionResponse>(`/api/dashboard/oauth/session/${encodeURIComponent(sessionID)}`),
  createToolGroup: (body: DashboardCreateToolGroupInput) =>
    requestJSON("/api/dashboard/tool-groups", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  updateToolGroup: (name: string, body: DashboardUpdateToolGroupInput) =>
    requestJSON(`/api/dashboard/tool-groups/${encodeURIComponent(name)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  deleteToolGroup: (name: string) =>
    requestJSON(`/api/dashboard/tool-groups/${encodeURIComponent(name)}`, {
      method: "DELETE",
    }),
  deleteServer: (name: string) =>
    requestJSON(`/api/dashboard/servers/${encodeURIComponent(name)}`, {
      method: "DELETE",
    }),
  setServerEnabled: (name: string, enabled: boolean) =>
    requestJSON(`/api/dashboard/servers/${encodeURIComponent(name)}/enabled`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled }),
    }),
  syncServerTools: (name: string) =>
    requestJSON<DashboardToolSyncResponse>(`/api/dashboard/servers/${encodeURIComponent(name)}/sync`, {
      method: "POST",
    }),
  syncAllServerTools: () =>
    requestJSON<DashboardSyncAllServersResponse>("/api/dashboard/servers/sync-all", {
      method: "POST",
    }),
  syncStatus: () => requestJSON<DashboardSyncStatusResponse>("/api/dashboard/servers/sync-status"),
  logs: (params?: DashboardLogQueryParams) =>
    requestJSON<DashboardLogListResponse>(`/api/dashboard/logs${buildLogSearchParams(params)}`),
  logDetail: (id: number) =>
    requestJSON<DashboardToolCallDetail>(`/api/dashboard/logs/${encodeURIComponent(String(id))}`),
  clearLogs: () =>
    requestJSON<{ deleted: number }>("/api/dashboard/logs", {
      method: "DELETE",
    }),
  logsExportUrl: (params?: DashboardLogQueryParams) =>
    `/api/dashboard/logs/export${buildLogSearchParams(params)}`,
  logArchives: () => requestJSON<DashboardLogArchivesResponse>("/api/dashboard/logs/archives"),
  rollLogArchive: (limit?: number) =>
    requestJSON<DashboardLogArchiveFile>("/api/dashboard/logs/archives/roll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(limit && limit > 0 ? { limit } : {}),
    }),
  archiveRows: (fileName: string, params?: DashboardLogQueryParams) =>
    requestJSON<DashboardLogListResponse>(
      `/api/dashboard/logs/archives/${encodeURIComponent(fileName)}/rows${buildLogSearchParams(params)}`,
    ),
  archiveDownloadUrl: (fileName: string) =>
    `/api/dashboard/logs/archives/${encodeURIComponent(fileName)}/download`,
  deleteArchive: (fileName: string) =>
    requestJSON<{ deleted: boolean; file_name: string }>(
      `/api/dashboard/logs/archives/${encodeURIComponent(fileName)}`,
      { method: "DELETE" },
    ),
  sessions: () => requestJSON<DashboardSessionsResponse>("/api/dashboard/sessions"),
  invalidateUpstreamSession: (serverName: string) =>
    requestJSON<{ invalidated: boolean; server_name: string }>(
      `/api/dashboard/sessions/upstream/${encodeURIComponent(serverName)}`,
      { method: "DELETE" },
    ),
  setToolEnabled: (name: string, enabled: boolean) =>
    requestJSON(`/api/dashboard/tools/${encodeURIComponent(name)}/enabled`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled }),
    }),
  setPromptEnabled: (name: string, enabled: boolean) =>
    requestJSON(`/api/dashboard/prompts/${encodeURIComponent(name)}/enabled`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled }),
    }),
};
