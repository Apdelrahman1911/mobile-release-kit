# Desktop UI test results

On December 2, 2026, the integrated Wave 3 production browser preview of application revision `97f372fa` passed **97/97 ui-test-actions checks** (52 original, 20 expanded interactive, 22 Quick jump and 3 final checks). The runner exited 0 with zero console or page errors. Desktop typecheck and all **2,554 desktop tests** passed (2,551 main suite and 3 command palette). The production build emitted **zero chunk-size warnings**. Its largest JavaScript chunk was 378.17 kB.

The run used the built-in Northstar Notes example, a fresh headless Chrome for Testing profile with an initial 1440 × 1000 window and a second 1024 × 700 CSS viewport, Chrome and ChromeDriver 153.0.8010.12, and ui-test-actions v4.4.2 at `8d1fdc28f271bcc12778255d803723ab76a0c033`. Browser input used the project's loopback WebDriver connection. Navigation checks used its semantic matcher and structural diff against Chromium's accessibility headings. The signed macOS app, native sheets, live stores and owner accounts were outside this browser run.

After the fixes in `1d2ba5c9`, axe-core reported zero WCAG A/AA violations on **11/11 browser-preview screens** in both light and dark themes. Store Console’s “Review delete” button reached 9.59:1 contrast in dark mode. GitHub form disclosure targets have a minimum height of 28 px.

## Final Wave 3 checks

| Check | Verified behavior |
| --- | --- |
| Quick jump footer | All four key hints appeared with the expected labels. The browser hit-tested both ends of each hint inside the open dialog. On macOS, the sidebar shortcut showed ⌘B. |
| Google Play reply | The editor accepted leading and trailing spaces, doubled interior spaces, a blank line and indentation. Approval showed the exact prepared text after the Play protocol trimmed the outer spaces. Cancel restored focus to Alex M.’s **Prepare a reply** button and preserved both review cards. |
| Reduced motion | At 1024 × 700, Chrome reported an active reduced-motion media query. Quick jump navigated from Overview to Signing & accounts, and the Apple tab opened. The full-run browser log recorded zero console or page errors. |

## Store Console fixes

| Area | Fix | Verified interaction |
| --- | --- | --- |
| App Store Connect review replies | The example returns a prepared response with an item ID, response ID, review ID and response body. | The approval dialog shows the original “Fast offline search” review text and the exact draft. Acknowledging enables Approve publish, clearing the checkbox disables it again, and Cancel preserves both reviews. |
| Google Play review replies | The example supplies explicit prepare and submit capability flags and structured capability entries. | Prepare a reply opens for Alex M. The approval step shows the original review and locks the draft text. The checkbox enables and disables submission, and Cancel preserves both reviews. |
| Google Play sections | Six named tabs keep the overview accessible and expose one detail panel at a time. Reviews shows an unanswered count. | Each click selects its associated panel. ArrowRight wraps from Capabilities to release tracks and moves focus and selection through all six tabs. |
| Portfolio filters | The results line uses the full portfolio app count. A zero-match search offers Reset filters in the empty state. | A provider filter shows 1 of 2 apps, a missing name shows 0 of 2, and resetting from the empty state restores both rows. Unit coverage also verifies the account setup message for a portfolio with zero apps. |

## Original 52 checks

Each count corresponds to a separately recorded runner outcome. Combined checks require every operation listed in the row to succeed.

| Area | Checked | Outcome |
| --- | --- | --- |
| Sidebar destinations | Overview, Build & release, Store Console, Store listing, Signing & accounts, Project settings, Build tools, GitHub, Build files, Recover work, Automation. Checked the current nav button, exact visible heading and accessibility heading for every destination. | 11 passed |
| Sidebar controls | Collapse and expand by button and toggle in both directions with Command+B and Control+B. Checked sidebar width for the buttons. | 1 passed |
| Appearance | Light, Dark and System. Checked pressed control, root preference, and computed color scheme against the browser's system preference. | 1 passed |
| Build & release | Version & Readiness, Local Builds, Store Release, History | 4 passed |
| GitHub | Connection & Repo, Local Git & Branches, Workflows & CI with a count badge, Pull Requests & Activity | 4 passed |
| Signing & accounts | Vault & Storage, Android, Apple, Providers | 4 passed |
| Store listing | Store text, Screenshots & images, Locale settings, Requirements | 4 passed |
| Project settings | All four groups, active group target, cross-group search by Android application ID and a search with zero matches | 1 passed |
| Portfolio | App Store, Google Play, Both providers, zero-match search, Reset filters and each provider’s Details link. Compared the row’s bundle or package identifier with the selected provider app after navigation | 1 passed |
| Store Console views | Portfolio, App Store Connect, Google Play | 3 passed |
| App Store Connect sections | Overview & Metadata, Versions & Screenshots, Builds & TestFlight, Ratings & Reviews, Monetization, Analytics & Quality, API Capabilities & Console Links | 7 passed |
| Apple review filters | Search, four-star rating, unanswered, clear and restore original reviews | 1 passed |
| Apple reply approval | Prepare, inspect exact draft, check approval gate, cancel and compare original reviews | 1 passed |
| Google Play content | Release tracks & rollouts, Listings & assets, Reviews, Vitals, Monetization, Limitations and console links | 6 passed |
| Google Play sub-tabs | Check the unanswered badge, cycle through all six tabs by keyboard, and verify the active heading | 1 passed |
| Play review filters | Search, four-star rating, unanswered, clear and restore original reviews | 1 passed |
| Play reply approval | Open, prepare, inspect exact draft, check approval gate, cancel and compare original reviews | 1 passed |

## Expanded interactive matrix

| Area | Interaction and observation | Outcome |
| --- | --- | --- |
| Keyboard tablists | Enter each tablist with Tab. Check Home, End, a complete ArrowRight cycle, and a complete ArrowLeft cycle with wraparound. After each key, verify focus, selected state, and the visible content panel’s label. Covered all 3 console views, 7 Apple sections and 6 Play sections. | 3 passed |
| Show technical details | Toggle the header checkbox on and off. Verify the Overview project-folder value, GitHub workflow SHA256 column heading, both portfolio app identifiers, and Play’s retained artifact hash values become visible and hide again. The GitHub check first confirms Workflow file preview status starts collapsed, then expands it before toggling the checkbox. | 4 passed |
| Portfolio filters | More filters expands and collapses both labelled date inputs. Combining Google Play with a matching search shows 1 of 2 apps. Extending the query to a miss shows 0 of 2. Reset clears both controls and restores 2 of 2 rows. | 2 passed |
| Project settings draft | Append `.qa` to a Group 1 app identifier. Switch to Version & build, return to App & platforms, then search from Version & build. The edited field retains its value throughout. | 1 passed |
| Review approval | Prepare a response for each provider, toggle acknowledgment back off, then press both Command+K and Control+K. Each approval stays visible, the acknowledgment checkbox retains focus, and Quick jump stays closed. Press Escape. Check dismissal, original review cards and focus on the originating review action. | 2 passed |
| 1024 × 700 viewport | Visit Overview, Store Console, GitHub, Project settings and Build & release. Check root and main content widths, click through the console, GitHub and build tabs, collapse and expand the sidebar, and exercise Command+B and Control+B on each screen. | 5 passed |
| Full-run observers | Inspect Chrome’s browser log for severe messages including page errors and unhandled rejections. Compare desktop and provider preview API calls with the expected read and preparation operations. Check HTTP request methods across reloads. | 3 passed |

The example contains one app per provider. Both Details links reached the provider tab with the matching identifier selected. Switching between two apps within the same provider remains unverified. The existing Play sub-tab check also verified the visible **1 unanswered** badge.

## Review dialog and favicon verification

Escape dismissed each approval dialog, preserved both review cards and returned focus to FieldWriter’s **Respond** button or Alex M.’s **Prepare a reply** button. The same suite verified both focus targets after clicking Cancel. The preview uses an inline SVG favicon. Chrome reported zero console or page errors.

## Quick jump and visual verification

| Quick jump journey | Passed |
| --- | ---: |
| Search each of the 11 workspace destinations by name | 11 |
| Search Light, Dark and System themes, technical details and both sidebar states | 6 |
| Search `testflight`, `vault` and `aab`, press Enter and verify the Store Console, Signing & accounts and Build files destinations respectively | 3 |
| Open by button, Command+K and Control+K, press Escape and check focus returns to the original element | 1 |
| Wrap through theme results with Up and Down, then select Build tools from a build search with Down and Enter | 1 |

The visual verifier passed **66/66** combinations across 11 screens in Light and Dark at 1440 × 900, 1280 × 800 and 1024 × 700. It detected zero horizontal overflow. All 66 full-viewport PNGs were captured under `/tmp/mrk-final-screenshots/`.

The temporary build records operation names at the desktop API and both provider fixture boundaries before dispatch. The observer verified receipt of the example-project call and both reply preparations. No unexpected API call or HTTP write method was observed. Display preferences and unsaved in-memory draft edits are part of these journeys.

## Packaged release observer

The macOS workflow checks out the pinned action source, opens a token-authenticated loopback session and starts a fresh session for the reopened payload. The observer verifies the original focused app and binds semantic actions to a snapshot ID and element ID. The workspace roster now requires Store Console and the sidebar/appearance scenario. The sidebar check requires a structural change receipt. The Git reader journey targets **Local Git & Branches** in **GitHub sections**. The metadata journey scopes the repeated invalid-text badge to **Store text counters**. The picker expands a compact sidebar before using its add-project button. Version confirmations require exact headings.

The role/label audit covered the native picker, saved-project details, metadata editor, CLI permission panel, vault, version editor, quit/reopen and local Git readback. Their original file-, permission-, identity- and repository-state checks still apply. WebKit's tab and toggle accessibility roles and values require a signed-media run on the release runner. The separate candidate and normal macOS tools use the XCTest path. The existing redesigned-UI visual verifier uses CDP.

All **15** tests in `tests/desktop/test_macos_release_media.py` passed with Python 3.14. A separate discovery run of `test_macos_*ui*.py` ran **139** tests with **21 failures and 61 errors**. Examples include hosted-Python preparation context refusals, missing diagnostic output and an expected profile digest mismatch. That discovery includes separate candidate and normal-runner tooling. These results leave the wider native test suite unresolved.

## Reproduce the browser run

Use desktop's lockfile dependencies, a checkout of the pinned upstream action, and a matching Chrome for Testing / ChromeDriver pair. No Python wheel is required. From the repository root run

```sh
python3.14 desktop/tools/test_ui_with_ui_test_actions.py \
  --action "$UI_TEST_ACTIONS_SOURCE" \
  --driver "$CHROMEDRIVER" \
  --browser "$CHROME_BINARY" > preview-results.json
```

The command builds with `VITE_MRK_BROWSER_PREVIEW=1`, starts Vite and ChromeDriver on loopback, creates a temporary profile, writes per-flow JSON to standard output and removes the build and profile on exit. The installed-app workflow remains the verification path for frozen release media.
