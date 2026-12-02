# Continuation security audit

Reviewed the desktop Store Console, portfolio, shared UI and performance utilities, dashboard IPC handlers, isolated Python workers and Apple and Google transports from base `7b4edcd3`. Verification used synthetic data. Two findings remain open in the native Rust IPC handlers.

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

## Open findings in native Rust code

1. **Native approval provenance.** At `desktop/src-tauri/src/asc_dashboard.rs:317` and `:323`, and `desktop/src-tauri/src/play_dashboard.rs:99`, the native owner checks the renderer's confirmation flag. It has no native record tying a submission to a prior review of the same account, target and text. The normal UI enforces review. Independent enforcement against a hostile main renderer would require native ownership of that approval.
2. **Worker output reaches IPC before frontend filtering.** `desktop/src-tauri/src/play_dashboard.rs:334` returns a bounded success object without an action-specific field projection. The ASC row check at `desktop/src-tauri/src/asc_dashboard.rs:471` admits bounded nested data, and the message check at `:486` admits arbitrary printable diagnostic text. Play also interpolates worker-controlled diagnostic tokens at `desktop/src-tauri/src/play_dashboard.rs:225`. A faulty worker can therefore return sensitive text to the invoking renderer. Frontend filtering protects ordinary dashboard state, but cannot withdraw the original IPC reply.

## Verification

| Check | Result |
| --- | --- |
| Desktop TypeScript and full npm suite | Passed. 2,561 desktop tests and 3 command-palette tests. |
| Desktop production build | Passed with zero Vite chunk warnings. |
| Requested Python 3.14 ASC and Play dashboard suites | 52 passed. |
| Additional ASC transport and Play auth suites | 59 passed. |
| Offline transport checks | Alternate and malformed auth and Play API ports and embedded controls rejected before connection. Malformed statuses and numeric retry headers handled. Token response representation and public ASC exception headers omit the synthetic marker. |
| Source layout | 399 tracked Python modules under `src/mobile_release/`. |

No live account, store mutation or packaged desktop runtime was exercised. The source review and synthetic tests establish the behavior of the inspected paths. They cannot establish that arbitrary provider-authored text contains no opaque secrets.
