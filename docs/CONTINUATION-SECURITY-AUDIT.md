# Continuation security audit

Reviewed the desktop Store Console, portfolio, shared UI and performance utilities, dashboard IPC handlers, isolated Python workers and Apple and Google transports from base `7b4edcd3`. Verification used synthetic data. Several native and provider boundaries remain open.

## Fixed in this branch

| Boundary | Change |
| --- | --- |
| External links | Apple links require an explicit HTTPS authority, an approved Apple domain and the default port. Play validates the original listing video, image and console URL before any text cleanup or browser normalization. Console links must resolve to the Play console origin and path. Both reject credentials, backslashes and control characters. Portfolio links are built from fixed store origins. |
| Diagnostic privacy | Both renderer protocols map known worker failure codes to local messages and give unknown codes a fixed fallback. ASC exceptions retain parsed throttling metadata. Google token-response objects omit the body from their diagnostic representation. |
| IPC and cache inputs | ASC uses data-only array elements, rejects credential-bearing fields and recognizable credential text in rows, and restricts sales and metric option names before forming read-cache keys. Play checks depth, node count, aggregate text length, data properties, finite numbers and reserved keys before projecting injected snapshots or reply results. The raw native frames have independent byte limits. |
| State and approval | Unknown status strings cannot resolve to inherited object properties. An unrelated Play capability entry cannot enable replies. Invalid action labels and explicit failures cannot become successful reply acknowledgements. The portfolio rejects malformed account identifiers, suppresses obsolete refresh results after reconfiguration and clears its snapshots on disposal. |
| Transport | Google authentication requests reject controls, malformed ports and alternate ports before connecting. Token responses require an integer success status. ASC ignores malformed numeric retry headers without exposing a conversion exception. |

## Paths verified

- The Apple worker receives the selected key through private stdin. Play receives credential material through a separate bounded stdin frame. The Rust spawn paths clear the environment. Bootstrap arguments identify runtime code, and OpenSSL receives keys through private descriptors. Authentication headers are created in Python. The reviewed paths do not deliberately place selected credentials in renderer requests, cache keys, process arguments or logs.
- ASC uses verified TLS to one fixed Apple host on port 443, checks pagination origin and path, refuses redirects, and bounds time, response size and decompressed sales reports. Google authentication uses fixed endpoints. The Publisher and Reporting client builds requests to official Google hosts, uses verified TLS, bounds reads and timeouts, and does not follow redirects.
- Native-mode page mount, portfolio search, filtering and quick-jump navigation do not publish or delete store content. ASC reads can run on mount. A Play refresh can create a temporary edit after the user acknowledges that risk. The worker attempts deletion in cleanup and reports failure. Review publication has a separate prepare, review and confirm flow. Preview uses fixture invokers.
- The generic performance request cache uses in-memory Maps, a pending-read limit and invalidation checks. Reserved names and NUL-containing keys remain distinct. No production dashboard credential path calls this cache. UI timing uses fixed milestone names.

## Open findings outside the permitted edit scope

1. **Native approval provenance.** At `desktop/src-tauri/src/asc_dashboard.rs:317` and `:323`, and `desktop/src-tauri/src/play_dashboard.rs:99`, the native owner checks the renderer's confirmation flag. It has no native record tying a submission to a prior review of the same account, target and text. The normal UI enforces review. Independent enforcement against a hostile main renderer would require native ownership of that approval.
2. **Worker output reaches IPC before frontend filtering.** `desktop/src-tauri/src/play_dashboard.rs:334` returns a bounded success object without an action-specific field projection. The ASC row check at `desktop/src-tauri/src/asc_dashboard.rs:471` admits bounded nested data, and the message check at `:486` admits arbitrary printable diagnostic text. Play also interpolates worker-controlled diagnostic tokens at `desktop/src-tauri/src/play_dashboard.rs:225`. A faulty worker can therefore return sensitive text to the invoking renderer. Frontend filtering protects ordinary dashboard state, but cannot withdraw the original IPC reply.
3. **Portfolio errors.** `desktop/src/storeConsole/portfolioProviders.ts:140` preserves free-form thrown messages from injected providers and uses them in warnings and tasks. An opaque token in such text cannot be reliably recognized. This adapter needs a local failure-message mapping at its own boundary.
4. **Play API transport origin.** `src/mobile_release/_play_dashboard_http.py:130` checks scheme and hostname but accepts the parsed port. Production dashboard URLs are assembled from fixed origins. Direct transport callers still lack the port-443 restriction now present in the auth transport.
5. **Play snapshot lifetime.** `desktop/src/storeConsole/playController.ts:297` can return a completed read to its original caller after an account switch. The display cache keys include the account and auth mode. Disposal at line 505 invalidates pending writes but retains the previous snapshot while the disposed controller is referenced. The unified controller now discards obsolete completions and clears its own state.

## Verification

| Check | Result |
| --- | --- |
| Desktop TypeScript and full npm suite | Passed. 2,558 desktop tests and 3 command-palette tests. |
| Requested Python 3.14 ASC and Play dashboard suites | 50 passed. |
| Additional ASC transport and Play auth suites | 59 passed. |
| Offline transport checks | Alternate and malformed auth ports and embedded controls rejected before connection. Malformed statuses and numeric retry headers handled. Token response representation and public ASC exception headers omit the synthetic marker. |
| Source layout | 399 tracked Python modules under `src/mobile_release/`. |

No live account, store mutation or packaged desktop runtime was exercised. The source review and synthetic tests establish the behavior of the inspected paths. They cannot establish that arbitrary provider-authored text contains no opaque secrets.
