// Synthetic, non-sensitive Tauri read fixtures for desktop UI verification.
//
// These fixtures exist only for desktop/tools/verify_redesigned_ui.mjs. They
// describe a made-up project and shipped static guidance. They do not read a
// real project, credentials, a Store account, a process, or the network.
//
// The browser bridge built from these values is deliberately closed:
// - only the commands listed in `responses` are answered;
// - event plumbing is answered so React can subscribe without native work;
// - anything that looks like a write is refused before a handler is chosen;
// - every other command is refused as unexpected.

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { storeDashboardFixture } from './store_dashboard_fixture.mjs';

export const SYNTHETIC_PROJECT = Object.freeze({
  id: 'synthetic-northstar',
  name: 'Northstar Notes',
  path: '/synthetic/example-project',
});

const METHOD_NAMES = [
  'app_info',
  'catalog',
  'project_snapshot',
  'release_version_observe',
  'environment_requirements',
  'installation_status',
  'installation_preparation_status',
  'application_read_status',
];

// A command matches this expression when it could mutate a project, a saved
// file, an installed component, a credential, a repository, or a Store. The
// verifier never intends to issue one; refusing them keeps an accidental UI
// click from becoming a synthetic write.
export const WRITE_COMMAND_PATTERN = new RegExp([
  '(^|_)(apply|save|write|start|prepare|execute|upload|publish|delete|remove|cancel|connect|disconnect',
  'allow|revoke|choose|create|set|update|install|uninstall|reveal|open|close|commit|push|merge|dispatch',
  'retry|cleanup|reserve|enroll|register|acquire|stage|clear|reset|recover|repair|edit|rename|switch',
  'review|submit|send|confirm|approve|decline|acknowledge|consent|unlock|lock|backup|restore|import',
  'export|refresh|run|launch|quit|exit|promote|download|fetch)(_|$)',
].join('|'), 'i');

// Commands that are explicitly read-only even though their name does not end
// in a normal query suffix. `choose_project` is added only when the caller
// explicitly asks for the synthetic seeded project.
export const SAFE_READ_COMMANDS = Object.freeze([
  'app_info',
  'catalog',
  'play_dashboard',
]);

function readJson(directory, name) {
  return JSON.parse(readFileSync(path.join(directory, name), 'utf8'));
}

function catalogFixture(desktopRoot) {
  const data = path.resolve(desktopRoot, '..', 'src', 'mobile_release', 'api', 'data');
  const assurance = {
    basis: 'static-text',
    projectCodeExecuted: false,
    toolsProbed: false,
    credentialsRead: false,
    gitObserved: false,
    storeContacted: false,
    writesPerformed: false,
    releaseReadiness: 'unknown',
  };
  return {
    schemaVersion: 1,
    schema: readJson(data, 'project.schema.json'),
    fields: readJson(data, 'field-help.json'),
    credentials: [],
    metadata: null,
    githubSetup: readJson(data, 'github-setup-v1.json').help,
    credentialGuide: readJson(data, 'credential-guide-v1.json'),
    githubConnection: readJson(data, 'github-connection-v1.json'),
    metadataText: readJson(data, 'metadata-text-help-v1.json'),
    releaseVersionEdit: readJson(data, 'release-version-help-v1.json'),
    assurance: { ...assurance, basis: 'schema-policy' },
  };
}

export function projectSnapshotFixture() {
  return {
    root: SYNTHETIC_PROJECT.path,
    observedAt: '2026-01-01T00:00:00.000Z',
    observationScope: 'single-request-non-atomic',
    config: {
      path: 'release/mobile-release.json',
      state: 'format-valid',
      content: null,
      issues: [],
      data: {
        schemaVersion: 1,
        version: { source: 'release/version.properties', nameKey: 'VERSION_NAME', buildKey: 'BUILD_NUMBER' },
        source: { candidateBranch: 'main', productionBranch: 'main' },
        android: { enabled: true, applicationId: 'com.example.northstar', identityStatus: 'unverified' },
        ios: { enabled: true, bundleId: 'com.example.northstar', identityStatus: 'unverified' },
        metadata: { root: 'release/store', androidLocales: ['en-US'], iosLocales: ['en-US'] },
        services: { androidFirebase: 'disabled', iosFirebase: 'disabled' },
        projectChecks: { preflight: [], androidArtifact: [], iosArtifact: [] },
      },
    },
    discovery: {
      state: 'unverified',
      partial: false,
      hints: {},
      scan: { entries: 0, sourceFiles: 0, sourceBytes: 0, excludedEntries: 0 },
      limits: {},
    },
    assurance: {
      basis: 'static-text',
      projectCodeExecuted: false,
      toolsProbed: false,
      credentialsRead: false,
      gitObserved: false,
      storeContacted: false,
      writesPerformed: false,
      releaseReadiness: 'unknown',
    },
    issues: [],
  };
}

export function createSyntheticReadFixtures({ desktopRoot, seedProject = false, appVersion = '0.0.0-verifier' }) {
  const responses = {
    app_info: {
      appName: 'Mobile Release Kit',
      appVersion,
      runtime: { state: 'available', reason: null, mode: 'development' },
      capabilities: {
        coreVersion: 'synthetic-read-fixture',
        apiVersion: 1,
        hostPlatform: 'macos',
        mode: 'read-only-foundation',
        methods: METHOD_NAMES.map((method) => ({ method, available: true, reason: 'Synthetic read fixture.' })),
        actions: [],
        limitations: ['Synthetic visual verification fixture. No native work or release assessment.'],
      },
      projectSelection: { available: seedProject, reason: seedProject ? null : 'Synthetic verification does not select a project unless --seed-project is set.' },
      projectPathSelection: { available: false, reason: 'Synthetic visual verification fixture.' },
      installation: null,
    },
    catalog: catalogFixture(desktopRoot),
    installation_preparation_status: {
      schemaVersion: 1,
      available: false,
      canStart: false,
      operationId: null,
      generation: null,
      phase: 'not-started',
      reason: 'unavailable-profile',
      newWorkClosed: false,
      assurance: 'preparation-status-only',
    },
    installation_status: {
      schemaVersion: 1,
      statusRevision: 1,
      available: false,
      canStart: false,
      operationId: null,
      phase: 'not-checked',
      reason: 'unavailable-profile',
      settlement: 'not-started',
      assessment: null,
    },
    environment_diagnostics_status: {
      schemaVersion: 1,
      statusRevision: 1,
      capability: { available: false, reason: 'unsupported-platform' },
      active: null,
      lastTerminal: null,
    },
    project_identity_status: {
      schemaVersion: 1,
      domain: 'project_identity',
      windowGeneration: '1'.repeat(32),
      statusRevision: 1,
      capability: { available: true, reason: 'available' },
      active: null,
      lastTerminal: null,
    },
    tool_acquisition_status: {
      schemaVersion: 1,
      statusRevision: 1,
      availability: 'available',
      operation: null,
    },
  };
  if (seedProject) {
    responses.choose_project = SYNTHETIC_PROJECT;
    responses.project_snapshot = projectSnapshotFixture();
  }
  return responses;
}

export function createSyntheticBridgeSource(responses, { allowChooseProject = false } = {}) {
  const payload = JSON.stringify(responses).replace(/</g, '\\u003c');
  const safeReads = [...SAFE_READ_COMMANDS, ...(allowChooseProject ? ['choose_project'] : [])];
  return `(() => {
    'use strict';
    const fixtures = JSON.parse(${JSON.stringify(payload)});
    const writePattern = ${WRITE_COMMAND_PATTERN.toString()};
    const safeReadCommands = new Set(${JSON.stringify(safeReads)});
    const passiveRead = (name) => safeReadCommands.has(name)
      || /(?:^|_)(status|state|catalog|help|read|list|snapshot|observe|preview|validate|suggest|report|dashboard)$/i.test(name);
    const bridge = {
      source: 'synthetic-tauri-read-fixture',
      calls: [],
      unexpected: [],
      writes: [],
      callbacks: new Map(),
      listeners: new Map(),
      nextCallback: 1,
      nextListener: 1,
    };
    Object.defineProperty(window, '__MRK_VERIFIER_BRIDGE__', { value: bridge, configurable: true });
    const argShape = (value) => {
      if (value === undefined) return null;
      if (value instanceof Uint8Array || Array.isArray(value)) return { kind: 'bytes', length: value.length };
      if (typeof value !== 'object' || value === null) return { kind: typeof value };
      return { kind: 'object', keys: Object.keys(value).slice(0, 32).sort() };
    };
    const refuse = (code, message) => {
      const error = { code, message, retryable: false };
      throw error;
    };
    const invoke = async (command, args) => {
      const name = typeof command === 'string' ? command : 'invalid-command';
      bridge.calls.push({ command: name, args: argShape(args) });
      if (name === 'play_dashboard' || name === 'asc_dashboard') {
        const result = (${storeDashboardFixture.toString()})(name, args?.request);
        if (result !== undefined) return result;
        bridge.unexpected.push(name);
        return refuse('verifier_dashboard_refused', 'Unsupported synthetic dashboard request.');
      }
      if (name === 'plugin:event|listen') {
        const eventId = bridge.nextListener++;
        bridge.listeners.set(eventId, { event: args && args.event, handler: args && args.handler });
        return eventId;
      }
      if (name === 'plugin:event|unlisten') {
        if (args && args.eventId !== undefined) bridge.listeners.delete(args.eventId);
        return null;
      }
      if (name === 'plugin:resources|close') return null;
      if (passiveRead(name)) {
        if (Object.prototype.hasOwnProperty.call(fixtures, name)) {
          return structuredClone(fixtures[name]);
        }
        bridge.unexpected.push(name);
        return refuse('verifier_unexpected_command', 'Synthetic verification has no read fixture for ' + name + '.');
      }
      if (writePattern.test(name)) {
        bridge.writes.push(name);
        return refuse('verifier_write_refused', 'Synthetic verification refuses write command ' + name + '.');
      }
      bridge.unexpected.push(name);
      return refuse('verifier_unexpected_command', 'Synthetic verification has no read fixture for ' + name + '.');
    };
    window.__TAURI_EVENT_PLUGIN_INTERNALS__ = {
      unregisterListener(_event, eventId) { bridge.listeners.delete(eventId); },
    };
    window.__TAURI_INTERNALS__ = {
      invoke,
      transformCallback(callback, once) {
        const id = bridge.nextCallback++;
        bridge.callbacks.set(id, { callback, once: !!once });
        return id;
      },
      unregisterCallback(id) { bridge.callbacks.delete(id); },
      convertFileSrc(value) { return String(value); },
    };
    window.isTauri = true;
  })();`;
}
