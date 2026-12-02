# Desktop UI test results

On December 2, 2026, the Vite browser preview passed **52 of 52** interactive checks. The runner printed `ui-test-actions: 52/52 checks passed` and exited 0. Both provider reply journeys reached approval and canceled with the original reviews intact.

The run used the built-in Northstar Notes example, a fresh headless Chrome for Testing profile at 1440 × 1000, Chrome and ChromeDriver 153.0.8010.12, and ui-test-actions v4.4.2 at `8d1fdc28f271bcc12778255d803723ab76a0c033`. Browser input used the project's loopback WebDriver connection. Navigation checks used its semantic matcher and structural diff against Chromium's accessibility headings. The signed macOS app, native sheets, live stores and owner accounts were outside this browser run.

## Store Console fixes

| Area | Fix | Verified interaction |
| --- | --- | --- |
| App Store Connect review replies | The example returns a prepared response with an item ID, response ID, review ID and response body. | The approval dialog shows the original “Fast offline search” review text and the exact draft. Acknowledging enables Approve publish, clearing the checkbox disables it again, and Cancel preserves both reviews. |
| Google Play review replies | The example supplies explicit prepare and submit capability flags and structured capability entries. | Prepare a reply opens for Alex M. The approval step shows the original review and locks the draft text. The checkbox enables and disables submission, and Cancel preserves both reviews. |
| Google Play sections | Six named tabs keep the overview accessible and expose one detail panel at a time. Reviews shows an unanswered count. | Each click selects its associated panel. ArrowRight wraps from Capabilities to release tracks and moves focus and selection through all six tabs. |
| Portfolio filters | The results line uses the full portfolio app count. A zero-match search offers Reset filters in the empty state. | A provider filter shows 1 of 2 apps, a missing name shows 0 of 2, and resetting from the empty state restores both rows. Unit coverage also verifies the account setup message for a portfolio with zero apps. |

## Interactive results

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
| Portfolio | App Store, Google Play, Both providers, zero-match search, Reset filters and each provider's Details link | 1 passed |
| Store Console views | Portfolio, App Store Connect, Google Play | 3 passed |
| App Store Connect sections | Overview & Metadata, Versions & Screenshots, Builds & TestFlight, Ratings & Reviews, Monetization, Analytics & Quality, API Capabilities & Console Links | 7 passed |
| Apple review filters | Search, four-star rating, unanswered, clear and restore original reviews | 1 passed |
| Apple reply approval | Prepare, inspect exact draft, check approval gate, cancel and compare original reviews | 1 passed |
| Google Play content | Release tracks & rollouts, Listings & assets, Reviews, Vitals, Monetization, Limitations and console links | 6 passed |
| Google Play sub-tabs | Check the unanswered badge, cycle through all six tabs by keyboard, and verify the active heading | 1 passed |
| Play review filters | Search, four-star rating, unanswered, clear and restore original reviews | 1 passed |
| Play reply approval | Open, prepare, inspect exact draft, check approval gate, cancel and compare original reviews | 1 passed |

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
