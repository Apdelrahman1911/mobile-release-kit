/**
 * Measures Build tools (Environment) screen DOM/AX node count & React render latency.
 * Run with:
 *   node --experimental-strip-types --import ./tests/helpers/workspace-jsx-loader.mjs ./scripts/bench_build_tools_ui.mjs
 */
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { performance } from 'node:perf_hooks';
import { Environment } from '../src/pages/Environment.tsx';
import { StoreConsole } from '../src/pages/StoreConsole.tsx';
import { ProgressiveDisclosure } from '../src/components/ProgressiveDisclosure.tsx';
import { AgentToolSetup } from '../src/components/AgentToolSetup.tsx';
import { EnvironmentController } from '../src/environment.ts';
import { EnvironmentDiagnosticsController } from '../src/environmentDiagnosticsController.ts';
import { AndroidBuildController } from '../src/androidBuild.ts';
import { ToolAcquisitionController } from '../src/toolAcquisitionController.ts';

function makeProps() {
  const noop = () => {};
  const info = {
    appVersion: '0.2.14',
    runtime: { state: 'available', mode: 'installed', pythonVersion: '3.14.10', coreVersion: '0.3.0', details: [] },
    capabilities: {
      coreVersion: '0.3.0',
      apiVersion: 1,
      hostPlatform: 'macos',
      mode: 'read-only-foundation',
      methods: ['capabilities', 'catalog', 'project.snapshot', 'config.validate', 'config.suggest', 'config.preview', 'github.setup.propose', 'credentials.assess', 'metadata.text.observe', 'metadata.text.validate', 'environment.requirements', 'release.evidence.observe']
        .map((method) => ({ method, available: true, reason: 'Implemented passive API.' })),
      actions: [],
      limitations: ['Read-only passive engine'],
    },
    localBuildPlatforms: { android: true, androidSigning: true, ios: true },
    xcodeSetup: { state: 'detected', guidance: 'Xcode detected.' },
    installation: { expectedLocation: '/Library/Application Support/MobileReleaseKit/Mobile Release Kit.app', runtimeRelease: '0.2.14', revealAvailable: true },
  };
  const draft = { schema_version: 1, app: { name: 'Northstar' }, android: { enabled: true }, ios: { enabled: true } };
  const session = {
    project: { id: 'p1', name: 'Northstar', path: '/tmp/northstar', discovered: {} },
    draft,
    baseline: draft,
    snapshot: null,
    revision: 1,
    dirty: false,
  };
  const envController = new EnvironmentController(() => session, () => null);
  const diagController = new EnvironmentDiagnosticsController({ selectedProject: () => session, otherOperationReason: () => null });
  const androidController = new AndroidBuildController({
    selectedProject: () => session,
    releaseVersion: () => null,
    otherOperationReason: () => null,
  });
  const toolAcqController = new ToolAcquisitionController({
    selectedProject: () => session,
    otherOperationReason: () => null,
    knownTools: () => [null, null, null],
  });
  const state = {
    ...envController.getSnapshot(),
    platform: 'android',
    operation: 'build',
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
  const agentToolSetupState = {
    selected: 'doctor',
    acknowledged: false,
    access: null,
    review: null,
    pending: false,
    revoking: false,
    issue: null,
    stale: false,
    nativeReadJoined: false,
  };
  const agentToolSetup = {
    subscribe: () => noop,
    getSnapshot: () => agentToolSetupState,
    remainingSeconds: () => null,
    ownerReason: () => null,
    prepareReason: () => null,
    consentReason: () => null,
    allowReason: () => null,
    checkReason: () => null,
    revokeReason: () => null,
    choose: noop,
    acknowledge: noop,
    prepareRequirements: async () => {},
    allow: async () => {},
    check: async () => {},
    revoke: async () => {},
  };
  return {
    info,
    api: null,
    preparationController: null,
    preview: false,
    session,
    state,
    controller: envController,
    diagnosticsState: diagController.getSnapshot(),
    diagnosticsController: diagController,
    toolPreparation: {
      state: toolAcqController.getSnapshot(),
      controller: toolAcqController,
      onHelp: noop,
    },
    toolSetup: {
      state: androidController.getSnapshot(),
      controller: androidController,
      onHelp: noop,
      sectionRef: { current: null },
    },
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

const scProps = {
  projectName: 'Northstar Notes',
  androidApplicationId: 'com.example.northstar',
  iosBundleId: 'com.example.northstar',
  preview: true,
  onNavigate: () => {},
};
let scHtml = renderToStaticMarkup(React.createElement(StoreConsole, scProps));
const scSamples = [];
for (let i = 0; i < 40; i++) {
  const t0 = performance.now();
  scHtml = renderToStaticMarkup(React.createElement(StoreConsole, scProps));
  scSamples.push(performance.now() - t0);
}
scSamples.sort((a, b) => a - b);
const scTagCount = (scHtml.match(/<[a-zA-Z][a-zA-Z0-9-]*/g) ?? []).length;

console.log(JSON.stringify({
  buildToolsCollapsedDomNodes: tagCount,
  buildToolsDetailsElements: detailsCount,
  buildToolsInteractiveAxNodes: interactiveCount,
  buildToolsHtmlBytes: html.length,
  buildToolsRenderMedianMs: Number(samples[Math.floor(samples.length / 2)].toFixed(3)),
  storeConsoleInitialDomNodes: scTagCount,
  storeConsoleInitialHtmlBytes: scHtml.length,
  storeConsoleRenderMedianMs: Number(scSamples[Math.floor(scSamples.length / 2)].toFixed(3)),
}, null, 2));
