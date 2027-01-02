// Pure workspace selection/display helpers for Meadeo Remote.

export function workspacePath(workspace) {
  if (!workspace) return '';
  return String(workspace.requestedPath || workspace.path || workspace.canonicalRoot || '');
}

export function workspaceLabel(workspace, fallbackLabel) {
  const fallback = fallbackLabel || '工作区';
  if (!workspace) return fallback;
  const label = workspace.label == null ? '' : String(workspace.label).trim();
  if (label) return label;
  const trimmed = workspacePath(workspace).replace(/[\\/]+$/, '');
  const base = trimmed.split(/[\\/]/).filter(Boolean).pop();
  return base || fallback;
}

export function workspaceDeviceLabel(workspace) {
  const id = workspace && workspace.deviceId ? String(workspace.deviceId) : '';
  if (!id) return '';
  return id.length > 14 ? id.slice(0, 8) + '…' + id.slice(-4) : id;
}

export function workspaceOptionText(workspace) {
  const label = workspaceLabel(workspace);
  const device = workspaceDeviceLabel(workspace);
  return device ? label + ' · ' + device : label;
}

export function resolveWorkspaceSelection(workspaces, selectedId) {
  const list = Array.isArray(workspaces)
    ? workspaces.filter(function (w) { return w && w.workspaceId; })
    : [];
  if (!list.length) return { workspace: null, selectedId: null, changed: selectedId != null };
  const found = list.find(function (w) { return w.workspaceId === selectedId; });
  if (found) return { workspace: found, selectedId: selectedId, changed: false };
  const first = list[0];
  return { workspace: first, selectedId: first.workspaceId, changed: selectedId !== first.workspaceId };
}
