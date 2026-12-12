import type { DashboardToolGroup } from "@/lib/types";
import { GROUP_ALLOW_PREFIX } from "./utils";

interface ClientAclPickerProps {
  allowAll: boolean;
  selectedGroups: string[];
  selectedServers: string[];
  groupChoices: string[];
  serverChoices: string[];
  toolGroups: DashboardToolGroup[];
  emptyServersMessage: string;
  onAllowAllChange: (checked: boolean) => void;
  onToggleGroup: (groupName: string) => void;
  onToggleServer: (serverName: string) => void;
}

export function ClientAclPicker({
  allowAll,
  selectedGroups,
  selectedServers,
  groupChoices,
  serverChoices,
  toolGroups,
  emptyServersMessage,
  onAllowAllChange,
  onToggleGroup,
  onToggleServer,
}: ClientAclPickerProps) {
  return (
    <div className="form-field">
      <span>Server Access Allow-List</span>
      <label className="clients-checkbox-row clients-allow-all-box">
        <input
          checked={allowAll}
          onChange={(e) => onAllowAllChange(e.target.checked)}
          type="checkbox"
        />
        <span>
          <strong>Allow all MCP servers (*)</strong> — grants access to all current and future registered servers.
        </span>
      </label>

      {!allowAll ? (
        <>
          <div className="clients-acl-subsection">
            <div className="clients-acl-subhead">
              <strong>Dynamic Tool Group Bindings (group:&lt;name&gt;)</strong>
              <span className="table-secondary">
                Auto-follows servers referenced by bound groups on every request
              </span>
            </div>
            {groupChoices.length > 0 ? (
              <div className="clients-server-grid">
                {groupChoices.map((groupName) => {
                  const checked = selectedGroups.includes(groupName);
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
                        onChange={() => onToggleGroup(groupName)}
                        type="checkbox"
                      />
                      <code>{`${GROUP_ALLOW_PREFIX}${groupName}`}</code>
                    </label>
                  );
                })}
              </div>
            ) : (
              <p className="empty-inline">No tool groups created yet.</p>
            )}
          </div>

          <div className="clients-acl-subsection">
            <div className="clients-acl-subhead">
              <strong>Direct MCP Servers</strong>
              <span className="table-secondary">Explicit server names</span>
            </div>
            {serverChoices.length > 0 ? (
              <div className="clients-server-grid">
                {serverChoices.map((srv) => {
                  const checked = selectedServers.includes(srv);
                  return (
                    <label
                      className={`clients-checkbox-row clients-server-option ${checked ? "is-checked" : ""}`}
                      key={srv}
                    >
                      <input
                        checked={checked}
                        onChange={() => onToggleServer(srv)}
                        type="checkbox"
                      />
                      <code>{srv}</code>
                    </label>
                  );
                })}
              </div>
            ) : (
              <p className="empty-inline">{emptyServersMessage}</p>
            )}
          </div>
        </>
      ) : null}
    </div>
  );
}
