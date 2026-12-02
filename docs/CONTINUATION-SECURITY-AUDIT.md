# Continuation security audit

Reviewed the desktop Store Console, portfolio, shared UI and performance utilities, dashboard IPC handlers, isolated Python workers and Apple and Google transports from base `7b4edcd3`. Verification used synthetic data. All five findings are closed.

## Fixed in this branch

| Boundary | Change |
| --- | --- |
| External links | Apple links require an explicit HTTPS authority, an approved Apple domain and the default port. Play validates the original listing video, image and console URL before any text cleanup or browser normalization. Console links must resolve to the Play console origin and path. Both reject credentials, backslashes and control characters. Portfolio links are built from fixed store origins. |
| Diagnostic privacy | Both renderer protocols map known worker failure codes to local messages and give unknown codes a fixed fallback. ASC exceptions retain parsed throttling metadata. Google token-response objects omit the body from their diagnostic representation. |
| IPC and cache inputs | ASC uses data-only array elements, rejects credential-bearing fields and recognizable credential text in rows, and restricts sales and metric option names before forming read-cache keys. Play checks depth, node count, aggregate text length, data properties, finite numbers and reserved keys before projecting injected snapshots or reply results. The raw native frames have independent byte limits. |
| State and approval | Unknown status strings cannot resolve to inherited object properties. An unrelated Play capability entry cannot enable replies. Invalid action labels and explicit failures cannot become successful reply acknowledgements. The portfolio rejects malformed account identifiers, suppresses obsolete refresh results after reconfiguration and clears its snapshots on disposal. |
| Transport | Google authentication requests reject controls, malformed ports and alternate ports before connecting. Token responses require an integer success status. ASC ignores malformed numeric retry headers without exposing a conversion exception. |
| Portfolio errors (finding 3) | The provider adapter maps recognized error codes to local messages and uses a fixed fallback code and message. Warnings, task details and task IDs use those local diagnostics. |
| Play API transport origin (finding 4) | The Publisher and Reporting transport validates the port before opening a connection. Omitted and explicit default ports connect to 443. Alternate and malformed ports produce a fixed error. |
| Play snapshot lifetime (finding 5) | Account, package and auth-mode changes invalidate pending reads. A superseded bulk refresh discards its entire result, including packages already read. Disposal clears the cache, reply draft and published snapshot. |

## Paths verified

- The Apple worker receives the selected key through private stdin. Play receives credential material through a separate bounded stdin frame. The Rust spawn paths clear the environment. Bootstrap arguments identify runtime code, and OpenSSL receives keys through private descriptors. Authentication headers are created in Python. The reviewed paths do not deliberately place selected credentials in renderer requests, cache keys, process arguments or logs.
- ASC uses verified TLS to one fixed Apple host on port 443, checks pagination origin and path, refuses redirects, and bounds time, response size and decompressed sales reports. Google authentication uses fixed endpoints. The Publisher and Reporting client builds requests to official Google hosts, uses verified TLS, bounds reads and timeouts, and does not follow redirects.
- Native-mode page mount, portfolio search, filtering and quick-jump navigation do not publish or delete store content. ASC reads can run on mount. A Play refresh can create a temporary edit after the user acknowledges that risk. The worker attempts deletion in cleanup and reports failure. Review publication has a separate prepare, review and confirm flow. Preview uses fixture invokers.
- The generic performance request cache uses in-memory Maps, a pending-read limit and invalidation checks. Reserved names and NUL-containing keys remain distinct. No production dashboard credential path calls this cache. UI timing uses fixed milestone names.

## Native Rust findings closed

1. **Native approval provenance.** Each dashboard owner retains one prepared mutation for up to ten minutes. ASC publication and Play replies require a successful preparation for the same native credential selection, review ID and exact reply text. Play also binds the package and auth mode. ASC deletion prepares the selected response ID locally when its review dialog opens. Vault-backed selections bind the project, document revision, context revision and credential record revision. ADC binds the credential document supplied to the worker. A confirmed submission consumes the matching grant before the worker starts, including when the worker later fails. The native check establishes the prepare/submit sequence. Human acknowledgement still takes place in the renderer.
2. **Worker output before IPC.** Both owners parse bounded JSON, screen nested keys and strings for credential markers, and project named fields for the requested operation before responding to the WebView. Native reply preparation verifies the worker preview against the request. Play error categories use a closed vocabulary. Worker messages, HTTP reasons and unknown error codes are discarded. ASC retains bounded retry metadata. Public review text and other designated provider content remain visible.

## Verification at `16e410f5`

| Check | Result |
| --- | --- |
| Native dashboard tests | Rust 1.98.1 passed 12 ASC and 6 Play tests. |
| macOS shell compilation | Development and installed shell profiles passed. The installed shell enables `desktop-shell,custom-protocol` and links the `mrk-macos-installed-native` dependency. |
| Cross-platform compilation | Cargo checked the library and test targets for x86_64 Windows MSVC and Linux GNU. |
| Desktop TypeScript and full npm suite | Passed. 2,562 main-suite tests and 14 command-palette and UI tests. |
| Desktop production build | Passed with zero Vite chunk warnings. |
| Browser preview | 97/97 ui-test-actions checks passed, including the Apple and Play approval dialogs. |
| Python 3.14 compilation | All 1,115 tracked Python files compiled with SyntaxWarning treated as an error. |
| Requested Python 3.14 ASC and Play dashboard suites | 52 passed. |
| Additional ASC transport and Play auth suites | 59 passed. |
| Offline transport checks | Alternate and malformed auth and Play API ports and embedded controls rejected before connection. Malformed statuses and numeric retry headers handled. Token response representation and public ASC exception headers omit the synthetic marker. |
| Source layout | 399 tracked Python modules under `src/mobile_release/`. |

No live account, store mutation or packaged desktop runtime was exercised. The source review and synthetic tests establish the behavior of the inspected paths. They cannot establish that arbitrary provider-authored text contains no opaque secrets.
