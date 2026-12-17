/**
 * Measures Build tools (Environment) screen DOM/AX node count & React render latency.
 * Run with:
 *   node --experimental-strip-types --import ./tests/helpers/workspace-jsx-loader.mjs ./scripts/bench_build_tools_ui.mjs
 */
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { performance } from 'node:perf_hooks';
import { Environment } from '../src/pages/Environment.tsx';
import { ProgressiveDisclosure } from '../src/components/ProgressiveDisclosure.tsx';
import { AgentToolSetup } from '../src/components/AgentToolSetup.tsx';

function makeProps() {
  const noop = () => {};
  const info = {
    appVersion: '0.2.14',
    runtime: { state: 'available', mode: 'installed', pythonVersion: '3.14.10', coreVersion: '0.3.0', details: [] },
    capabilities: {
      protocolVersion: 1,
      methods: ['capabilities', 'catalog', 'project.snapshot', 'config.validate', 'config.suggest', 'config.preview', 'github.setup.propose', 'credentials.assess', 'metadata.text.observe', 'metadata.text.validate', 'environment.requirements', 'release.evidence.observe'],
      limitations: ['Read-only passive engine'],
      hostPlatform: 'macos',
    },
    localBuildPlatforms: { android: true, androidSigning: true, ios: true },
    xcodeSetup: { state: 'detected', guidance: 'Xcode detected.' },
    installation: { expectedLocation: '/Library/Application Support/MobileReleaseKit/Mobile Release Kit.app', runtimeRelease: '0.2.14', revealAvailable: true },
  };
  const session = {
    project: { id: 'p1', name: 'Northstar', path: '/tmp/northstar', discovered: {} },
    draft: { schema_version: 1, app: { name: 'Northstar' }, android: { enabled: true }, ios: { enabled: true } },
    revision: 1,
    dirty: false,
  };
  const state = {
    platform: 'android',
    operation: 'build',
    pending: null,
    error: null,
    stale: false,
    result: {
      state: 'ready',
      hostPlatform: 'macos',
      context: { platform: 'android', operation: 'build' },
      help: {
        platform: { label: 'Release platform', requiredness: 'required', what: '', why: '', where: '', format: '', failure: '' },
        operation: { label: 'Activity', requiredness: 'required', what: '', why: '', where: '', format: '', failure: '' },
      },
      requirements: Array.from({ length: 8 }, (_, i) => ({
        id: `req-${i}`,
        help: { label: `Tool ${i}`, requiredness: 'required', requiredWhen: 'Build', what: `Tool description ${i}`, why: 'Required', where: 'Install path', format: 'bin', failure: 'Missing' },
        baseline: { kind: 'exact-pin', version: '17.0.1', build: '1', sha256: 'a'.repeat(64), maxBytes: 1024000 },
      })),
      limitations: ['Requirements only; tools not checked.'],
    },
    resultBinding: { projectId: 'p1', mode: 'native', draftRevision: 1 },
  };
  const controller = { startReason: () => null, refresh: async () => {}, setContext: noop };
  const diagnosticsState = {
    status: { availability: 'available', phase: 'idle', canStart: true, active: false, reason: null },
    error: null,
    context: { platform: 'android', operation: 'build' },
    result: null,
    stale: false,
    starting: false,
    cancelling: false,
  };
  const diagnosticsController = {
    startReason: () => null,
    start: async () => {},
    cancel: async () => {},
    refresh: async () => {},
    setContext: noop,
  };
  const toolPreparation = {
    state: {
      mode: 'native',
      status: { availability: 'available', phase: 'idle', canStart: true, reason: null },
      error: null,
      starting: false,
      cancelling: false,
      visible: true,
    },
    controller: { setVisible: noop, prepare: async () => {}, start: async () => {}, cancel: async () => {}, refresh: async () => {} },
    onHelp: noop,
  };
  const toolSetup = {
    state: {
      mode: 'native',
      buildMode: 'unsigned',
      retainCandidateInputs: false,
      signing: { selection: null, issue: null },
      project: null,
      visible: true,
      selectionPending: false,
      verifyUploadSignature: false,
      catalogStatus: null,
      catalogListening: false,
      catalogReadPending: false,
      catalogPending: null,
      catalogUnconfirmed: false,
      catalogCancelClaimed: null,
      catalogCancelPending: false,
      catalogError: null,
      catalogIssue: false,
      toolSources: null,
      sourcesListening: false,
      sourcesReadPending: false,
      sourcesPending: false,
      sourcesUnconfirmed: false,
      sourcesIssue: false,
      sourcesError: null,
      sourcesCancelClaimed: null,
      toolRegistration: null,
      registrationListening: false,
      registrationReadPending: false,
      registrationPending: null,
      registrationUnconfirmed: false,
      registrationIssue: false,
      registrationError: null,
      registrationCancelClaimed: null,
      registrationCancelPending: false,
      registrationConsent: null,
      toolService: null,
      serviceListening: false,
      serviceReadPending: false,
      servicePending: null,
      serviceUnconfirmed: false,
      serviceIssue: false,
      serviceError: null,
      serviceCancelClaimed: null,
      serviceCancelPending: false,
      serviceConsent: null,
      connectionGeneration: 1,
      selectionGeneration: 1,
      contextGeneration: 1,
      requestGeneration: 1,
      listening: false,
      initialized: true,
      readPending: false,
      status: { availability: 'available', phase: 'idle', canStart: true, reason: null },
      consent: null,
      pending: null,
      originalUnconfirmed: false,
      historical: false,
      cancelClaimed: null,
      error: null,
      observationIssue: null,
      nativeBlocked: false,
      integrityFailed: false,
      generationLost: false,
    },
    controller: {
      setToolSetupVisible: noop,
      refreshCatalog: async () => {},
      selectToolchain: async () => {},
      recoverToolchain: async () => {},
      chooseToolSource: async () => {},
      inspectSources: async () => {},
      registerSources: async () => {},
      checkService: async () => {},
      requestServiceRegistration: async () => {},
      openServiceSettings: async () => {},
    },
    onHelp: noop,
    sectionRef: { current: null },
  };
  const agentToolSetup = {
    subscribe: () => noop,
    snapshot: () => ({ mode: 'native', status: null, error: null, pending: null, stale: false }),
    ownerReason: () => null,
    allow: async () => {},
    revoke: async () => {},
    refresh: async () => {},
  };
  return {
    info,
    api: null,
    preparationController: null,
    preview: false,
    session,
    state,
    controller,
    diagnosticsState,
    diagnosticsController,
    toolPreparation,
    toolSetup,
    toolDelegation: React.createElement(
      ProgressiveDisclosure,
      { title: 'Let a command-line tool do this', description: 'Optional.', needsAttention: false },
      React.createElement(AgentToolSetup, { controller: agentToolSetup }),
    ),
    onRetry: noop,
    onSettings: noop,
    onHelp: noop,
    loading: false,
  };
}

const props = makeProps();
// Warmup
let html = renderToStaticMarkup(React.createElement(Environment, props));
const samples = [];
for (let i = 0; i < 40; i++) {
  const t0 = performance.now();
  html = renderToStaticMarkup(React.createElement(Environment, props));
  samples.push(performance.now() - t0);
}
samples.sort((a, b) => a - b);
const tagCount = (html.match(/<[a-zA-Z][a-zA-Z0-9-]*/g) ?? []).length;
const detailsCount = (html.match(/<details\b/g) ?? []).length;
const interactiveCount = (html.match(/<(button|input|select|textarea|summary|a)\b/g) ?? []).length;

console.log(JSON.stringify({
  buildToolsCollapsedDomNodes: tagCount,
  buildToolsDetailsElements: detailsCount,
  buildToolsInteractiveAxNodes: interactiveCount,
  buildToolsHtmlBytes: html.length,
  buildToolsRenderMedianMs: Number(samples[Math.floor(samples.length / 2)].toFixed(3)),
}, null, 2));
