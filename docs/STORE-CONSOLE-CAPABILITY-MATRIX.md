# Store Console capability matrix · Desktop 0.2.15

Store Console reads app, release and customer-review data, supports developer responses to individual reviews, and integrates **Direct Store Delivery (`#79`)** for preflighted Google Play and App Store Connect artifact uploads under manual-public-release guardrails. Use **Portfolio** to find an app, **App Store Connect** or **Google Play** to inspect its records and approve a reply, and **Direct Delivery** to validate and submit signed release artifacts.

## 3-OS Platform Parity Summary (`#19`, `#201`, `#202`, `#203`)

All Store Console, credential custody, Apple provisioning, local Android build/signing, and CLI/agent bridge surfaces operate with full parity across **macOS**, **Linux**, and **Windows**. **Only local `xcodebuild` iOS Archive/Export remains macOS-only.**

| Capability | macOS (`arm64` / `x86_64`) | Linux (`x86_64`) | Windows (`x64`) |
| --- | --- | --- | --- |
| Store Console (Portfolio, ASC, Google Play, Direct Delivery `#79`) | Supported | Supported | Supported |
| OS-backed encrypted credential vault | macOS login Keychain | Linux Secret Service | Windows DPAPI (`CryptProtectData`, `CRYPTPROTECT_UI_FORBIDDEN`, NTFS owner-only ACLs) |
| Apple App Store Connect provisioning (Bundle IDs, keys, certs, P12, profiles) (`#203`) | Supported | Supported | Supported |
| Local Android build & upload-key signing (`#201`, `#202`) | Supported | Supported (`linux-gnu-x86_64`) | Supported (`windows-msvc-x86_64`, direct JVM launch, zero `cmd.exe`) |
| Local `xcodebuild` iOS Archive / Export | **macOS-only** | Not available (requires Xcode) | Not available (requires Xcode) |
| Application Service & CLI/Agent bridge transport | Unix domain sockets | Unix domain sockets | Authenticated Windows Named Pipes |

## Access and consent

| Surface | What grants access | What crosses the boundary |
| --- | --- | --- |
| App Store Connect | The qualified installed runtime resolves the current iOS Store assignment for the P8, key ID and issuer ID. Persistent custody uses the Desktop OS-backed vault (macOS login Keychain, Linux Secret Service, or Windows DPAPI with `CRYPTPROTECT_UI_FORBIDDEN` and NTFS owner-only ACLs). | A private stdin frame supplies the worker with signing material. It signs a short-lived ES256 JWT (10 minutes by default) and sends it to Apple over HTTPS. |
| Google Play | Choose **Vault** for the assigned service-account credential or **ADC** for Application Default Credentials. Supported across qualified installed macOS, Windows, and Linux runtimes (and explicitly configured development runtimes). | The native owner passes credential material over stdin. A service account uses an RS256 assertion, an authorized-user ADC document uses a refresh token, and external-account ADC uses Workload Identity Federation with a file-sourced subject token, Google STS and optional IAM service-account impersonation. Publisher and Reporting requests use their respective OAuth scopes. |
| Direct Store Delivery (`#79`) | Gated by `Capability::StoreUploads` (`#82`) and explicit two-step preflight + single-use SHA-256 confirmation token bound to the exact artifact digest. | Pure stdlib HTTPS to `androidpublisher.googleapis.com` and `api.appstoreconnect.apple.com` with 3xx redirect refusal, durable `0600` confirmation digest replay fence, and zero credential material in argv, environment, or renderer DTOs. |
| Browser preview | Synthetic fixtures supply the example apps, metrics and reviews. | Preview invokes fixture handlers. It has no native credential access, direct upload execution, or live reply submission. |

The renderer supplies operation names, identifiers, options and approval flags. Private keys, assertions, refresh tokens and access tokens stay out of worker argv, environment values, logs and renderer results. For ADC, the native owner can use an absolute **path** from `GOOGLE_APPLICATION_CREDENTIALS` or the standard gcloud ADC location. Account roles, app assignments, enabled Google APIs and provider data availability determine which reads succeed. A live read is required to establish access for a particular account.

## Apple · App Store Connect

Paths in this table use `https://api.appstoreconnect.apple.com/v1` unless an explicit version is shown. Each path identifies an actual resource read or write. Included relationships come back with their parent. The dashboard requests one list page by default, accepts up to ten, and reports truncation with `hasMore`.

| Area / Desktop operations | Method and path | Returned data and limits |
| --- | --- | --- |
| Apps · `apps` | GET `/apps` | Name, bundle ID and SKU with visible icon, build and version relationships. A 403 on the richer request triggers narrower includes and finally an app-summary read. |
| Versions · `versions` | GET `/apps/{app}/appStoreVersions`, `/appStoreVersions/{version}` | Version state, platform, related build and localizations. The portfolio selects a live version only from qualifying states. |
| Metadata · `appInfos`, `localizations` | GET `/apps/{app}/appInfos`, `/appStoreVersions/{version}/appStoreVersionLocalizations`, `/appStoreVersionLocalizations/{localeId}` | App information, categories, localized app information and version-specific listing text. |
| Media · `screenshots`, `previews` | GET `/appStoreVersionLocalizations/{localeId}/appScreenshotSets` and `/appStoreVersionLocalizations/{localeId}/appPreviewSets` | Sets with included screenshots or previews. The reader can resolve localization IDs from a version or app. |
| Territories and price · `availability`, `pricing` | GET `/apps/{app}/appAvailabilityV2`, then GET `/v2/appAvailabilities/{availability}/territoryAvailabilities`. GET `/apps/{app}/appPriceSchedule`. | Territory availability, base territory, manual/automatic schedule dates and price-point links. An amount requires a returned price point. |
| TestFlight · `builds`, `betaGroups`, `testers` | GET `/builds` filtered by app, `/builds/{build}`, `/apps/{app}/betaGroups`, `/betaGroups/{group}`, `/betaGroups/{group}/betaTesters`, `/betaTesters` filtered by app | Build processing and expiry, beta review state, localized test notes, group and tester summaries. Warnings derive from returned states. Group membership and related counts are bounded by access and page limits. |
| Reviews · `reviews` | GET `/apps/{app}/customerReviews`, `/customerReviews/{review}` with response included | Rating, territory, review text and developer response. Search, distribution and answered counts describe the fetched sample. |
| Review actions · `prepareResponse`, `submitResponse`, `deleteResponse` | Local preparation. POST `/customerReviewResponses` to publish or replace. DELETE `/customerReviewResponses/{response}` to remove. | The operator reviews the exact action in a modal, checks the acknowledgement and approves. Writes require literal `confirmed: true`. Apple controls moderation and public visibility. |
| Purchases · `purchases`, `subscriptionGroups`, `subscriptions` | GET `/apps/{app}/inAppPurchasesV2`, `/apps/{app}/subscriptionGroups`, `/subscriptionGroups/{group}/subscriptions` | In-app purchase and subscription catalog. An app-level subscription view uses subscriptions included with its groups. |
| Sales and Trends · `sales` | GET `/salesReports` | A vendor number is required. The worker decodes bounded gzip TSV for summary SALES 1_0 (daily, weekly, monthly, yearly) and summary SUBSCRIPTION 1_3 (daily). Eligibility, retention and report generation affect availability. Financial reconciliation and `/financeReports` are outside this dashboard. |
| Analytics · `analyticsRequests`, `analyticsReports`, `analyticsInstances`, `analyticsSegments` | GET `/apps/{app}/analyticsReportRequests`, `/analyticsReportRequests/{request}`, `/analyticsReportRequests/{request}/reports`, `/analyticsReports/{report}/instances`, `/analyticsReportInstances/{instance}/segments` | Follow existing requests to report instances and segment metadata, including download links. Request creation, historical snapshot generation and segment ingestion are outside this reader. |
| Quality · `metrics`, `diagnostics` | GET `/apps/{app}/perfPowerMetrics`, `/builds/{build}/perfPowerMetrics`, `/builds/{build}/diagnosticSignatures` | Power/performance summaries and diagnostic signatures. An app-level diagnostics read looks up its latest visible build first. Usage thresholds can yield empty metrics. Diagnostic logs require a separate workflow. |
| Reference · `capabilities` | Local catalog | Lists supported operations, role guidance, limitations and console links. |

## Google · Android Publisher v3 and Play Developer Reporting v1beta1

Publisher paths below are relative to `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/{packageName}`. In rows marked **edit**, append the listed GET paths to `/edits/{editId}`. Reporting paths are relative to `https://playdeveloperreporting.googleapis.com/v1beta1`.

| Area | Method and path | Returned data and limits |
| --- | --- | --- |
| Apps | Reporting GET `/apps:search` | Python client can page through apps visible to the Reporting identity. Desktop selects the project's configured package. Publisher requires a known package and has no account-wide app list. |
| App details and releases · edit | GET `/details`, `/tracks`, `/countryAvailability/{track}`, `/testers/{track}` | Contact fields, default language, release names/status, version codes, rollout fraction, localized notes, countries and tester Google Groups. Group addresses do not enumerate individual members. |
| Artifacts · edit | GET `/bundles`, `/apks` | Version codes and reported hashes. These reads return artifact metadata. |
| Listings and images · edit | GET `/listings`, `/listings/{language}/{imageType}` | Localized text/video and image IDs, URLs and hashes for icons, feature graphics, phone/tablet/TV/Wear screenshots and TV banners. |
| Reviews and replies | Publisher GET `/reviews`. Local `prepareReply`. Publisher POST `/reviews/{reviewId}:reply` via `submitReply`. | Reviews, existing replies and bounded rating summaries. The modal shows the prepared text (up to 350 characters), requires acknowledgement, then sends literal `confirmed: true` for that review. Reply submission is separate from the temporary edit. |
| Monetization | Publisher GET `/inappproducts`, `/subscriptions`, `/subscriptions/{product}/basePlans/{plan}/offers` | One-time products, subscriptions with base plans, and offers for each returned plan. |
| Android vitals | Reporting POST `/apps/{package}/{metricSet}:query` | Daily aggregates over a 28-day window. Queried resources are `crashRateMetricSet`, `anrRateMetricSet`, `slowStartRateMetricSet`, `slowRenderingRateMetricSet`, `lmkRateMetricSet`, `excessiveWakeupRateMetricSet` and `stuckBackgroundWakelockRateMetricSet`. Each query reports availability independently. |
| Quality issues | Reporting GET `/apps/{package}/anomalies`, `/apps/{package}/errorIssues:search` | Reported anomalies and grouped error issues ordered by report count. An empty result cannot certify app health. |

**Temporary-edit consent.** Desktop requires `editConsent: true` before a live snapshot. Opening an edit can invalidate another in-progress edit. After POST `/edits` returns a usable ID, the worker makes its reads and attempts DELETE `/edits/{editId}` in `finally`, including on a read failure. The worker reserves time for cleanup and never calls commit. If deletion fails, inspect `capabilities.runtime.publisher.temporaryEdit.deleted`, `cleanupError` and the dashboard warning. A lost creation response or interrupted process can leave remote cleanup unconfirmed. [Google Play edits](https://developers.google.com/android-publisher/edits)

## Unified Store Portfolio

Refresh combines Apple app, version, build, TestFlight and review reads with consented snapshots for configured Play packages. Filter by provider, platform, status, text or actual update date. App totals, reviews and attention items retain their provider identity. A completed internal Play release does not establish a live production version. A partial refresh can show the healthy provider alongside a failure, or retain the last successful records marked stale. Distinguish an empty provider result from a filter with zero matches.

The shipped Portfolio wires **Details**, **Build**, **Listing** and **Accounts** to navigation. Its reusable review component accepts an optional submit callback. The shipped page supplies none. Open the corresponding provider tab for reply approval.

## Direct Store Delivery (`#79`)

Desktop `0.2.15` exposes a guarded direct-delivery flow across the Python core (`mobile-release deliver` in [direct_store_delivery.py](../src/mobile_release/direct_store_delivery.py)), native Rust IPC ([direct_store_delivery.rs](../desktop/src-tauri/src/direct_store_delivery.rs)), and Desktop UI ([DirectDeliveryPanel.tsx](../desktop/src/components/store-console/DirectDeliveryPanel.tsx)):

| Operation | Safety boundary and behavior |
| --- | --- |
| Google Play upload (`android-aab` / `android-apk`) | Defaults to the `internal` track; production track writes are `draft`-only (`ERROR_IF_IN_REVIEW`), preserve unrelated track releases, reject duplicate `versionCode`, verify upload SHA-256 readback, and never auto-delete an ambiguous edit. |
| App Store Connect operations (`asc-testflight-assign`, `asc-review-submit`, `ipa-build-upload`) | Enforces `autoNotifyEnabled: false` before TestFlight beta group assignment and `MANUAL` release type for App Store review submission; unimplemented `ipa-build-upload` fails closed unless explicitly opted in for live qualification (`#64`). |
| Authorization and replay protection | Enforces `Capability::StoreUploads` (`#82`) in the Rust backend, binds a single-use confirmation token to the exact artifact SHA-256 with a durable `0600` replay fence, and requires explicit operator approval before execution. |

## Unsupported or restricted work

| Area | Where the operator completes it |
| --- | --- |
| Apple account and legal | Use the Developer Program enrollment flow for membership. Use App Store Connect Business for agreements, tax forms and banking. Agreement signatures require the Account Holder. App Review message threads and resolution correspondence require the console. [Enrollment](https://developer.apple.com/programs/enroll/) · [Tax information](https://developer.apple.com/help/app-store-connect/manage-tax-information/provide-tax-information/) |
| Apple reports and administration | Use the relevant Apple report workflow for financial statements or a historical analytics request. Apple also offers separate APIs for users and invitations. These capabilities have no Desktop Store Console operation. [Apple finance reports](https://developer.apple.com/documentation/appstoreconnectapi/get-v1-financereports) |
| Play policy and finance | Use Play Console for Policy Center status and appeals, pre-launch reports, account billing and payout configuration. Bulk acquisition, install and earnings exports require separate access to a customer-owned Cloud Storage bucket. Supplying a bucket name alone does not fetch reports. |
| Play declarations | Review App content and Data safety in Play Console. The dashboard cannot read back those declarations. Publisher exposes a separate Safety Labels write API. Human review of the declarations is still required. [Publisher REST reference](https://developers.google.com/android-publisher/api-ref/rest) |
| Both stores | Account access, legal attestations and release approval belong to the authorized operator. Neither dashboard proves customer consent, review acceptance, release readiness or worldwide publication from a successful snapshot or reply receipt. |

See the [Apple adapter](../src/mobile_release/asc_dashboard.py), [Play adapter](../src/mobile_release/play_dashboard.py), [Play authentication](../src/mobile_release/play_dashboard_auth.py), [Desktop wiring](../desktop/src/pages/StoreConsole.tsx) and [portfolio provider reads](../desktop/src/storeConsole/portfolioProviders.ts).
