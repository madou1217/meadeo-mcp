import test from 'node:test';
import assert from 'node:assert/strict';

import {
  workspacePath,
  workspaceLabel,
  workspaceDeviceLabel,
  workspaceOptionText,
  resolveWorkspaceSelection
} from '../client/public/workspace-core.mjs';

const wsA = {
  workspaceId: 'ws-a',
  deviceId: '9251f2e0-7a4a-4035-a15c-9b219f9d192e',
  label: 'ai_home project',
  requestedPath: '/Users/model/projects/feature/ai_home',
  rootStatus: 'confirmed'
};
const wsB = {
  workspaceId: 'ws-b',
  deviceId: '11112222-3333-4444-5555-666677778888',
  requestedPath: '/srv/data/',
  canonicalRoot: '/srv/data',
  rootStatus: 'pending'
};

test('workspace path prefers requestedPath then path then canonicalRoot', () => {
  assert.equal(workspacePath(wsA), '/Users/model/projects/feature/ai_home');
  assert.equal(workspacePath({ path: '/tmp/one', canonicalRoot: '/tmp/two' }), '/tmp/one');
  assert.equal(workspacePath({ canonicalRoot: '/tmp/two' }), '/tmp/two');
  assert.equal(workspacePath(null), '');
});

test('workspace label falls back to the final path component', () => {
  assert.equal(workspaceLabel(wsA), 'ai_home project');
  assert.equal(workspaceLabel(wsB), 'data');
  assert.equal(workspaceLabel({ label: '   ', canonicalRoot: '/var/app' }), 'app');
  assert.equal(workspaceLabel({}), '工作区');
  assert.equal(workspaceLabel(null), '工作区');
});

test('workspace labels include a stable short device id for switching', () => {
  assert.equal(workspaceDeviceLabel(wsA), '9251f2e0…192e');
  assert.equal(workspaceDeviceLabel({ deviceId: 'short' }), 'short');
  assert.equal(workspaceDeviceLabel({}), '');
  assert.equal(workspaceOptionText(wsA), 'ai_home project · 9251f2e0…192e');
  assert.equal(workspaceOptionText(wsB), 'data · 11112222…8888');
  assert.equal(workspaceOptionText({ label: 'Local', requestedPath: '/tmp' }), 'Local');
});

test('workspace selection keeps an existing choice and falls back to the first workspace', () => {
  const list = [wsA, wsB];
  assert.deepEqual(resolveWorkspaceSelection(list, 'ws-b'), { workspace: wsB, selectedId: 'ws-b', changed: false });
  assert.deepEqual(resolveWorkspaceSelection(list, 'missing'), { workspace: wsA, selectedId: 'ws-a', changed: true });
  assert.deepEqual(resolveWorkspaceSelection(list, null), { workspace: wsA, selectedId: 'ws-a', changed: true });
});

test('empty or malformed workspace lists clear the selection safely', () => {
  assert.deepEqual(resolveWorkspaceSelection([], 'ws-a'), { workspace: null, selectedId: null, changed: true });
  assert.deepEqual(resolveWorkspaceSelection(null, null), { workspace: null, selectedId: null, changed: false });
  const filtered = resolveWorkspaceSelection([null, { label: 'no id' }, wsB], 'ws-b');
  assert.equal(filtered.workspace, wsB);
  assert.equal(filtered.changed, false);
});
