# Desktop and core performance

## Measurement scope

The reference is handover commit `95b5ebecef733d8368540ec22e8bb23b519c6b39`. Measurements use an Apple M4 on macOS 27.0 (26A428), Python 3.14.6, Node 24.12.0 and the desktop lockfile with Vite 7.3.1. Durations are local wall times and can vary with other work on the machine. The bundle sizes use exact bytes and gzip level 9 with a zero timestamp. Packaged Tauri assets are local files. Gzip sizes describe compressibility.

## Handover baseline

| Production asset | Raw bytes | Gzip bytes |
| --- | ---: | ---: |
| index-C1BpS1hV.js | 3,793,458 | 931,359 |
| index-9LDrKk1L.css | 84,716 | 18,625 |

`cd desktop && npm run build` took 16.52 s including TypeScript. Vite transformed 410 modules in 1.95 s. All 2,470 tests in `npm test` passed in 17.00 s wall time (16,885.828084 ms reported by Node). The longest test took 9,905.45225 ms. It builds a fixture app, compiles a Swift probe and runs a real WebKit status-backlog regression.

## Startup and render findings

At handover the [application shell](../desktop/src/App.tsx) imported seven page modules and the panels for its ten navigation destinations. Settings and automation were among the views assembled in the shell. The [entry point](../desktop/src/main.tsx) mounts this shell synchronously. Splitting statically imported modules into files allows independent vendor caching. Deferring their evaluation requires an asynchronous boundary in the consuming screen.

The bootstrap obtains app information before checking catalogue availability and loading the catalogue. Controller-specific status reads have different native operation owners, original-operation recovery paths and generations. The [WebKit regression](../desktop/tests/workspace-native-status.test.mjs) checks for exactly one bootstrap across 3,600 status deliveries. A repeated equivalent native read was not established by these measurements.

The [configuration editor](../desktop/src/components/GuidedConfigurationFields.tsx) previously rebuilt its grouped layout and validated its current-review projection on every search keystroke and parent update. It also matched each field repeatedly for row visibility, section visibility and the summary count. It now reuses the layout for the same catalogue, session and mode, and computes matching fields and groups together. Search input updates immediately while matching is debounced. Clearing a search for group navigation takes effect immediately. A pending picker field remains visible.

The shipped [field catalogue](../src/mobile_release/api/data/field-help.json) has 41 fields across five groups (6, 9, 7, 12 and 7). For a nonempty search with no attention or pending picker, the previous implementation made 130 predicate calls per render. Those calls covered the total count (41), Advanced expansion (7), five group counts (41) and row visibility (41). The revised search makes 41 calls when a settled query changes and zero when its memoized inputs are reused. These are operation counts derived from the render paths. The editor modules for grouped configuration are loaded when those controls first mount.

## Revised desktop build

| Emitted asset | Raw bytes | Gzip bytes | Loaded for |
| --- | ---: | ---: | --- |
| feature-guided-configuration-BeRPoN-X.css | 2,615 | 854 | First configuration edit view |
| feature-components-BQyhGexI.css | 5,414 | 1,531 | Startup |
| index-Bj9XiBWG.css | 76,689 | 17,141 | Startup |
| vendor-tauri-CBSxOpAl.js | 1,180 | 593 | Startup |
| feature-guided-configuration-hHsM8Re7.js | 7,935 | 3,066 | First configuration edit view |
| feature-pages-CIU8v32o.js | 66,738 | 18,592 | Startup |
| index-D4qzOjhU.js | 126,566 | 29,742 | Startup |
| vendor-react-DJzcuUew.js | 221,715 | 68,721 | Startup |
| feature-components-BWD8yfDP.js | 931,313 | 224,052 | Startup |
| feature-runtime-CoIkH256.js | 2,444,719 | 582,420 | Startup |

Startup JavaScript totals **3,792,231 bytes raw and 924,120 bytes gzipped** across six statically imported files. The browser can reuse both vendor chunks across application-only updates. The first configuration editor view loads its own script and stylesheet. Most startup code remains eager. Vite still reports two chunks over 500 kB.

| Measurement | Handover | Revised |
| --- | ---: | ---: |
| Transformation count | 410 modules | 412 modules |
| Vite build | 1.95 s | 2.12 s |
| Full typecheck and build | 16.52 s | 12.50 s |
| Desktop test wall time | 17.00 s | 17.82 s |
| Desktop tests passed | 2,470 | 2,487 |
| Isolated V8 module-parse proxy, median of five | 42.300 ms | 34.541 ms |

The parse proxy reads the startup scripts into memory before timing one Node VM SourceTextModule construction per asset, in a fresh process for each sample. Handover samples in ms were 40.764, 37.063, 50.373, 42.300 and 44.170. Revised samples were 33.490, 32.880, 34.541, 36.376, 34.845. This excludes JS evaluation, layout and WebView I/O. The timings do not establish a desktop cold-start speedup.

The [request cache](../desktop/src/perf/requestCache.ts) and [virtual list](../desktop/src/perf/useVirtualList.ts) are available for callers with explicit freshness and fixed-row contracts. Existing native operation statuses still use their original controllers. The cache retains up to 128 completed values and tracks up to 128 distinct pending reads by default. Invalidation removes matching in-flight reads from the cache, so later completion can reach its original caller without overwriting a fresh value.

Set `VITE_MRK_PERF_METRICS=1` at build time or set local storage key `mrk.perf.metrics` to `1` before loading the page to record `mrk:workspace-mount` and `mrk:configuration-load` in the browser User Timing timeline. The first measures module initialization to React's first boundary commit. The second measures the first guided editor module request to module availability.

## Python CLI and discovery

Each import observation uses a fresh Python 3.14 interpreter with `PYTHONPATH=src` and warm filesystem and bytecode caches. After one warm-up, run the following commands from the repository root. For the import timing, repeat the second command five times. CLI help uses a parent process timer around `python3.14 -m mobile_release --help` with stdout discarded.

```sh
PYTHONPATH=src python3.14 -X importtime -c 'import mobile_release.cli'
PYTHONPATH=src python3.14 -c 'import time; t0=time.perf_counter(); import mobile_release.cli; print((time.perf_counter()-t0)*1000)'
```

| Measurement | Handover | Revised |
| --- | ---: | ---: |
| Import inside Python, median | 62.805 ms | 10.774 ms |
| Importtime cumulative (single instrumented run) | 65,580 µs | 10,869 µs |
| CLI help, process start through exit, median | 102.935 ms | 38.901 ms |
| Android project discovery including Git | 1,267.303 ms | 1,230.127 ms |
| Android project discovery without Git | 7.197 ms | 3.513 ms |
| Config load | 0.152 ms | 0.161 ms |
| Local Git context (HEAD, tree, status, HEAD recheck, branch) | 959.020 ms | 1,098.732 ms |
| AAB ZIP structural inspection | 1.571 ms | 1.604 ms |
| iOS artifact snapshot and inspection | 35.117 ms | 63.333 ms |

Import samples in ms were 61.810, 62.474, 62.805, 63.327 and 63.385 before, and 10.710, 10.642, 11.536, 10.774 and 10.906 after. Help samples were 104.412, 101.104, 106.638, 102.935 and 98.627 before, and 39.358, 38.213, 39.156, 38.390 and 38.901 after. CLI parser construction now defers command dependencies. A comparison of all 17 help texts and 91 previously exposed names checked text, type, defining module and function signature.

For the operation medians, five calls ran in one process per revision against disposable fixtures. The Android fixture extends the existing [unit-test project](../tests/unit/helpers.py) with 120 Kotlin files and a single local commit on main. The Git context measurement supplied a synthetic repository name. The AAB ZIP had 203 stored entries. The iOS case used the existing [artifact set](../tests/unit/ios_artifact_helpers.py), including its linked archive and symbols. The Git and archive paths retain their original validation and process ownership checks. These five-sample observations include host scheduling variation.

The Git-free discovery comparison uses the same Android project shape without initializing Git. Name filtering now occurs before symlink, exclusion and regular-file checks for candidate sources. Instrumenting `Path.is_file` on a separate untimed scan showed 290 calls before and 4 after. Matching names still undergo the original checks, and cancellation checkpoints still run for each entry.

## Regression and visual verification

On this Mac, the CLI/build and configuration/discovery suites passed 70 tests on the handover tree in 20.072 s (20.26 s wall). The revised suites passed 71 tests in 13.300 s (13.56 s wall), including the new candidate-probe regression. With the CLI performance tests included, 83 tests passed in 9.054 s (9.16 s wall). Both sets used a canonical temporary path so the file-custody checks see the physical macOS directory. The first run with the OS-provided `/var` alias produced two directory-custody errors on the handover tree. The test durations varied between runs.

```sh
TMPDIR="$(realpath "$TMPDIR")" PYTHONPATH=src python3.14 -m unittest \
  tests.unit.test_cli_and_build tests.unit.test_config_discovery tests.unit.test_cli_performance
cd desktop
npm run typecheck
node --experimental-strip-types --test --test-isolation=none --test-concurrency=1 tests/perf-utilities.test.mjs
npm run build
npm test
```

An extended Python run covered CLI/build, recovery, initialization transactions, build inputs, local project preflight and Android release notes. The recovery fixture encountered the same file-permission error on the handover and revised trees under the default umask. Repeating the revised run with `umask 077` and the canonical temporary directory produced 156 passes, one skip and zero failures in 51.048 s (51.17 s wall).

The focused desktop suite passed all 17 tests. The complete suite passed all 2,487, including the WebKit workspace backlog regression. The final production build contained ten CSS and JS assets. A check for the verifier bridge identifier and synthetic Store fixture markers found zero matches in the emitted files.

The [UI verifier](../desktop/tools/verify_redesigned_ui.mjs) accepts an alternate desktop checkout with `--root`. From this repository root, the following command targets a checkout containing the redesign and writes one full-viewport, scaled PNG per combination.

```sh
node desktop/tools/verify_redesigned_ui.mjs --root "$REDESIGN_DESKTOP" \
  --png-dir "$OUTPUT_DIR/png" --report "$OUTPUT_DIR/report.json"
```

Brave rendered 11 screens in the redesigned tree at `9c16a7a1c307f9ab1d1e0448de826eda2669623f`, with the Northstar Notes synthetic project, in light and dark at 1440×900, 1280×800 and 1024×700. All 66 combinations passed. The sidebar narrowed from 264 px to 72 px and restored. The two 1440 px body backgrounds were rgb(255, 255, 255) and rgb(9, 9, 11). The run produced 66 PNGs with zero recorded console errors, uncaught page errors or horizontal overflow. Store Console showed the synthetic project identifiers. Provider panels still awaited integration in that checkout. The tools-only Store responses cover synthetic Apple apps, versions and reviews, and a Google Play snapshot. Their direct fixture checks exercised package identity, review parsing and refusal of reply submission.

## Round 2 — Post-Redesign & Chunk-Splitting Verification

Measured on the same M4 and toolchain as above, starting at `b1b3b6c2` with Store Console and Quick Jump. Both production modes previously emitted two oversized scripts. After splitting the runtime and component layers by domain, the largest scripts are **378,172 bytes native** and **372,172 bytes in browser preview**. Both builds completed without warnings at Vite's default limit.

| Desktop measurement | Before | After |
| --- | ---: | ---: |
| Native JS and CSS combined | 4,315,896 B | 4,317,849 B |
| Preview JS and CSS combined | 4,343,280 B | 4,353,157 B |
| Native startup JS files | 6 | 22 |
| Native startup JS, raw / gzip-9 bytes | 3,851,463 / 939,088 | 3,862,442 / 952,673 |
| Startup JS parse proxy, five-process median | 29.744 ms | 28.521 ms |
| Native Vite build, 446 modules | 2.12 s | 1.55 s |
| Native `npm run build`, including TypeScript | 14.68 s | 10.66 s |
| `npm run typecheck` | 11.57 s | 8.95 s |
| `npm test`, 2,552 passed | 16.69 s | 14.52 s |

The split added 10,979 raw bytes to the startup scripts. The parse proxy excludes module evaluation and WebView startup. Build and test times are single wall-clock observations. The final typecheck, test suite and native build ran consecutively with no warnings, including React act or Suspense diagnostics.

<details>
<summary>Exact minified JS and CSS sizes in bytes</summary>

| Asset (content hash omitted) | Native before | Native after | Preview before | Preview after |
| --- | ---: | ---: | ---: | ---: |
| feature-components-build.js | — | 256,694 | — | 256,685 |
| feature-components-configuration.css | — | 2,855 | — | 2,855 |
| feature-components-configuration.js | — | 189,132 | — | 189,086 |
| feature-components-git.js | — | 262,364 | — | 262,364 |
| feature-components-shared.js | — | 16,049 | — | 16,048 |
| feature-components.css | 6,972 | 4,118 | 6,972 | 4,118 |
| feature-components.js | 946,049 | 224,148 | 946,049 | 224,148 |
| feature-guided-configuration.css | 2,637 | 2,637 | 2,637 | 2,637 |
| feature-guided-configuration.js | 7,455 | 7,930 | 7,455 | 7,886 |
| feature-pages.css | 6,538 | 6,538 | 6,538 | 6,538 |
| feature-pages.js | 104,682 | 94,126 | 104,682 | 94,125 |
| feature-runtime-agents.js | — | 171,847 | — | 163,701 |
| feature-runtime-android.js | — | 335,751 | — | 324,174 |
| feature-runtime-apple.js | — | 171,115 | — | 166,287 |
| feature-runtime-artifacts.js | — | 146,394 | — | 139,765 |
| feature-runtime-configuration.js | — | 297,250 | — | 293,235 |
| feature-runtime-git.js | — | 174,521 | — | 168,701 |
| feature-runtime-github-protocols.js | — | 170,072 | — | 161,926 |
| feature-runtime-github.js | — | 378,172 | — | 372,172 |
| feature-runtime-metadata.js | — | 311,833 | — | 308,245 |
| feature-runtime-tools.js | — | 78,612 | — | 77,733 |
| feature-runtime.js | 2,445,229 | 215,245 | 2,351,163 | 178,163 |
| feature-store-console.css | 40,517 | 40,517 | 40,517 | 40,517 |
| feature-store-console.js | 242,271 | 232,769 | 242,271 | 242,915 |
| feature-ui.js | — | 10,994 | — | 10,994 |
| index.css | 158,043 | 158,043 | 158,043 | 158,043 |
| index.js | 132,463 | 133,973 | 132,463 | 134,017 |
| preload.js | — | 1,110 | — | 1,110 |
| preview.js | — | — | 121,517 | 121,996 |
| vendor-react.js | 221,715 | 221,715 | 221,715 | 221,715 |
| vendor-tauri.js | 1,325 | 1,325 | 1,258 | 1,258 |

</details>

From `desktop`, `node --test tests/vite-chunks.test.mjs` builds both modes, checks every JS and CSS asset against 500,000 bytes and traverses static and dynamic chunk imports to detect cycles. Both cases passed. Rollup included `preview.ts` and `storeConsole/previewFixtures.ts` only in preview mode. A native rebuild over the preview output also removed the previous preview files. The synthetic Store SKU `NORTHSTAR-IOS-01`, present in the original native bundle, occurred only in the final preview build.

| Python measurement | Before | After |
| --- | ---: | ---: |
| CLI import inside interpreter | 12.414 ms | 10.627 ms |
| CLI cumulative importtime, single run | 11,503 µs | 11,204 µs |
| CLI help, process start to exit | 45.934 ms | 39.041 ms |
| Discovery with Git | 1,199.467 ms | 1,047.193 ms |
| Discovery without Git | 3.569 ms | 5.085 ms |
| Configuration load | 0.178 ms | 0.150 ms |
| Local Git context | 1,010.362 ms | 846.412 ms |
| AAB structural inspection | 2.130 ms | 3.949 ms |
| iOS snapshot and inspection | 40.464 ms | 36.702 ms |

Python measurements repeat the five-sample fixture protocols above on the same Python sources. The spread reflects run-to-run variation. The untimed Git-free discovery probe made four `Path.is_file` calls on both runs.

## Round 3 — Browser Render, Interaction & Memory Profile

Wave-3 commit `a2752a2f`, Apple M4, macOS 27.0, headless Chromium 156.0.8078.4 at 1440 × 900. Five fresh browser contexts loaded the production browser-preview build from a loopback HTTP server with the browser cache disabled. Load timings use Navigation and Paint Timing. Interaction timings use `performance.now()` through the animation frame following a verified UI change, allowing one paint opportunity. Frame scheduling contributes to these times.

| Measurement | Samples | Median |
| --- | ---: | ---: |
| DOMContentLoaded / load event end / first contentful paint | 5 loads each | 41.0 / 41.0 / 112.0 ms |
| Sidebar click to destination heading, all 11 screens | 165 switches | 33.3 ms |
| Store Console heading, first visit / revisit | 5 / 10 | 333.2 / 32.45 ms |
| Store provider switch, Portfolio → Apple → Google Play → Portfolio | 30 switches | 32.9 ms |
| Apple Overview ↔ Versions / Play Release tracks ↔ Listings | 20 per provider | 33.15 / 32.9 ms |
| Quick Jump, ⌘K to focused search / input to filtered result | 15 each | 29.0 / 37.1 ms |
| Quick Jump, ⌘K through filtered result | 15 sequences | 69.2 ms |

Each context started on Overview with no project selected. The sidebar sample covers its first three circuits, with each click checked against the active destination and page heading. Store switches used the loaded example project and checked the selected tab and visible panel. Quick Jump inserted `testflight`, verified that only Store Console matched, then closed with Escape. The combined time includes automation between opening and entering text. The five measured runs recorded **0 console errors and 0 uncaught page errors**.

| Sidebar switches completed | 0 (initial Overview) | 33 | 66 | 99 |
| --- | ---: | ---: | ---: | ---: |
| Median post-GC JS heap, bytes | 10,407,540 | 13,417,012 | 14,876,632 | 15,199,164 |

Every heap sample used CDP forced GC and `Performance.getMetrics` (`JSHeapUsedSize`) on Overview after 300 ms of settling. The median paired increase after 33 switches was 3,009,556 bytes. Growth slowed across subsequent circuits and was still positive at 99 switches. The run establishes neither a steady-state bound nor a leak diagnosis. These figures cover synthetic preview data in Chromium. Native WKWebView rendering, Tauri IPC, live Store responses and total process memory need separate measurements.
