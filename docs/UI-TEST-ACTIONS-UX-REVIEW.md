# Desktop UI test results

On December 2, 2026, the Vite browser preview at app commit `59adf988bbf2d4570ed7e235f7879ec851da6bc8` passed **49 of 52** interactive checks. The runner exited 1. Both provider reply flows stopped before the approval step. No reply was submitted.

The run used the built-in Northstar Notes example, a fresh headless Chrome for Testing profile at 1440 × 1000, Chrome and ChromeDriver 153.0.8010.12, and ui-test-actions v4.4.2 at `8d1fdc28f271bcc12778255d803723ab76a0c033`. Browser input used the project's loopback WebDriver connection. Navigation checks used its semantic matcher and structural diff against Chromium's accessibility headings. The signed macOS app, native sheets, live stores and owner accounts were outside this browser run.

## Findings to fix

| Priority | Reproduce in the example project | Observed result | Acceptance check |
| --- | --- | --- | --- |
| High | Store Console → App Store Connect → Ratings & Reviews → Respond on “Fast offline search”. Enter a draft and choose **Review response**. | The UI reports that the draft reply did not match the bounded protocol. The preview's prepared item lacks the item ID required by the parser and the response identifier needed by the controller. | Return a valid synthetic prepared response. Show the exact draft and review in the approval dialog. Keep Publish disabled until acknowledged. Cancel must dismiss the dialog and preserve both displayed reviews. |
| High | Store Console → Google Play → Reviews. Find the unanswered review from Alex M. | **Prepare a reply** is disabled. The preview fixture's supported/unavailable lists do not supply the reply capability flags or matrix entries recognized by the Play parser. | Supply the expected capabilities in the example snapshot. Prepare the exact draft, verify submission requires confirmation and cancel back to the original reviews. |
| Medium | Open Google Play and look for a way to switch between the six requested areas. | All six sections render on one scrolling page. The provider exposes zero section tabs. | Provide named, keyboard-operable section navigation with an active state. Check the selected section and its associated panel. |
| Medium | In Portfolio, limit to one provider or search for a nonexistent app. | Filtering one of two apps yields a count based on the already-filtered list. A zero-match search displays “No app records were returned” and suggests configuring an account. Reset restores both original rows. | Keep the unfiltered total, distinguish a filtered-out app from an empty account, and offer Reset in the empty state. |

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
| Apple reply approval | Prepare, inspect exact draft, check approval gate, cancel and compare original reviews | 1 failed at preparation |
| Google Play content | Release tracks & rollouts, Listings & assets, Reviews, Vitals, Monetization, Limitations and console links | 6 passed for visible section headings |
| Google Play sub-tabs | Switch between the six named areas | 1 failed at tab discovery |
| Play review filters | Search, four-star rating, unanswered, clear and restore original reviews | 1 passed |
| Play reply approval | Open, prepare, inspect exact draft, check approval gate, cancel and compare original reviews | 1 failed at the disabled entry control |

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
