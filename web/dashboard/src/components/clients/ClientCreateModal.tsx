import type { DashboardToolGroup } from "@/lib/types";
import { ClientAclPicker } from "./ClientAclPicker";
import type { AccessFormState } from "./utils";

export interface CreateClientFormState extends AccessFormState {
  name: string;
  customToken: string;
}

export function createEmptyCreateForm(): CreateClientFormState {
  return {
    name: "",
    description: "",
    allowAll: false,
    selectedGroups: [],
    selectedServers: [],
    customToken: "",
  };
}

interface ClientCreateModalProps {
  form: CreateClientFormState;
  error: string;
  creating: boolean;
  groupNames: string[];
  serverNames: string[];
  toolGroups: DashboardToolGroup[];
  onChange: (updater: (prev: CreateClientFormState) => CreateClientFormState) => void;
  onClose: () => void;
  onSubmit: () => void;
}

export function ClientCreateModal({
  form,
  error,
  creating,
  groupNames,
  serverNames,
  toolGroups,
  onChange,
  onClose,
  onSubmit,
}: ClientCreateModalProps) {
  return (
    <div className="modal-backdrop" onClick={onClose} role="presentation">
      <section className="modal-panel" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <p className="panel-label">MCP Clients</p>
            <h2>Create MCP Client</h2>
          </div>
          <button className="secondary-action" onClick={onClose} type="button">
            Close
          </button>
        </div>

        <div className="modal-form">
          <label className="form-field">
            <span>Client name</span>
            <input
              className="table-filter form-input"
              onChange={(e) => onChange((prev) => ({ ...prev, name: e.target.value }))}
              placeholder="gemini-dev"
              value={form.name}
            />
          </label>

          <label className="form-field">
            <span>Description</span>
            <input
              className="table-filter form-input"
              onChange={(e) => onChange((prev) => ({ ...prev, description: e.target.value }))}
              placeholder="Development agent with access to selected MCP servers"
              value={form.description}
            />
          </label>

          <label className="form-field">
            <span>Custom access token (optional)</span>
            <input
              className="table-filter form-input"
              onChange={(e) => onChange((prev) => ({ ...prev, customToken: e.target.value }))}
              placeholder="Leave blank to auto-generate a secure random token"
              type="password"
              value={form.customToken}
            />
          </label>

          <ClientAclPicker
            allowAll={form.allowAll}
            emptyServersMessage="No MCP servers registered yet. Register servers or tool groups first, or enable Allow All above."
            groupChoices={groupNames}
            onAllowAllChange={(checked) => onChange((prev) => ({ ...prev, allowAll: checked }))}
            onToggleGroup={(groupName) =>
              onChange((prev) => ({
                ...prev,
                selectedGroups: prev.selectedGroups.includes(groupName)
                  ? prev.selectedGroups.filter((g) => g !== groupName)
                  : [...prev.selectedGroups, groupName],
              }))
            }
            onToggleServer={(serverName) =>
              onChange((prev) => ({
                ...prev,
                selectedServers: prev.selectedServers.includes(serverName)
                  ? prev.selectedServers.filter((s) => s !== serverName)
                  : [...prev.selectedServers, serverName],
              }))
            }
            selectedGroups={form.selectedGroups}
            selectedServers={form.selectedServers}
            serverChoices={serverNames}
            toolGroups={toolGroups}
          />

          {error ? <p className="form-error">{error}</p> : null}
        </div>

        <div className="modal-footer">
          <button className="secondary-action" onClick={onClose} type="button">
            Cancel
          </button>
          <button
            className="primary-action"
            disabled={creating}
            onClick={onSubmit}
            type="button"
          >
            {creating ? "Creating..." : "Create Client"}
          </button>
        </div>
      </section>
    </div>
  );
}
