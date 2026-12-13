export const GROUP_ALLOW_PREFIX = "group:";

const CONNECT_ORIGIN_STORAGE_KEY = "mcpjungle.dashboard.connectOrigin";
const SAVED_ORIGINS_STORAGE_KEY = "mcpjungle.dashboard.savedOrigins";

export interface AccessFormState {
  description: string;
  allowAll: boolean;
  selectedGroups: string[];
  selectedServers: string[];
}

export function tryExtractOrigin(raw?: string): string {
  if (!raw) return "";
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  try {
    const u = new URL(trimmed);
    if (u.protocol === "http:" || u.protocol === "https:") {
      return u.origin;
    }
  } catch {
    // ignore partial or invalid URL while typing
  }
  return "";
}

export function loadSavedOrigins(): string[] {
  try {
    const raw = window.localStorage.getItem(SAVED_ORIGINS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .map((item) => (typeof item === "string" ? tryExtractOrigin(item) : ""))
      .filter(Boolean);
  } catch {
    return [];
  }
}

export function persistSavedOrigins(origins: string[]) {
  try {
    window.localStorage.setItem(SAVED_ORIGINS_STORAGE_KEY, JSON.stringify(origins));
  } catch {
    // ignore storage errors
  }
}

export function loadStoredConnectOrigin(): string {
  try {
    return window.localStorage.getItem(CONNECT_ORIGIN_STORAGE_KEY) ?? "";
  } catch {
    return "";
  }
}

export function persistConnectOrigin(origin: string) {
  try {
    window.localStorage.setItem(CONNECT_ORIGIN_STORAGE_KEY, origin);
  } catch {
    // ignore storage errors
  }
}

export function formatShortDate(iso?: string) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString([], { hour12: false });
}

export function formatRelative(iso?: string) {
  if (!iso) return "Never";
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return iso;
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

export function formatExpiry(iso?: string) {
  if (!iso) return "-";
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return iso;
  const diffSec = Math.floor((ts - Date.now()) / 1000);
  if (diffSec <= 0) return "Expired";
  if (diffSec < 3600) return `in ${Math.max(1, Math.floor(diffSec / 60))}m`;
  if (diffSec < 86400) return `in ${Math.floor(diffSec / 3600)}h`;
  return `in ${Math.floor(diffSec / 86400)}d`;
}

export function formatResourceLabel(resource?: string) {
  if (!resource) return "All endpoints";
  try {
    const u = new URL(resource);
    return `${u.pathname}${u.search}` || resource;
  } catch {
    return resource;
  }
}

export function splitAllowList(allowList: string[]) {
  const allowAll = allowList.includes("*");
  const groups: string[] = [];
  const servers: string[] = [];
  for (const entry of allowList) {
    if (entry === "*") continue;
    if (entry.startsWith(GROUP_ALLOW_PREFIX)) {
      const gName = entry.slice(GROUP_ALLOW_PREFIX.length).trim();
      if (gName && !groups.includes(gName)) groups.push(gName);
    } else if (!servers.includes(entry)) {
      servers.push(entry);
    }
  }
  return { allowAll, groups, servers };
}

export function buildAllowList(form: Pick<AccessFormState, "allowAll" | "selectedGroups" | "selectedServers">): string[] {
  if (form.allowAll) return ["*"];
  return [
    ...form.selectedGroups.map((g) => `${GROUP_ALLOW_PREFIX}${g}`),
    ...form.selectedServers,
  ];
}

export function parseRedirectLines(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}
