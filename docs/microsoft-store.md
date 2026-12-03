# Microsoft Store for Mobile Release Kit

The reserved Store app is [Mobile Release Kit](https://apps.microsoft.com/detail/9NC323KV4W9D). The registered MSIX identity is recorded in [identity.json](../packaging/microsoft-store/identity.json). The Microsoft Account app ID is an identity reference from Partner Center. Use the client ID of the Entra automation application for authentication.

## Validation

- **Microsoft Store MSIX packaging check** runs on a GitHub-hosted Windows runner on relevant pull requests and by dispatch. It uses the installed Windows SDK to validate the manifest and round-trip an unsigned package with an inert x64 executable. It checks the Store package family name, manifest identity, version, full-trust entry point and payload hashes. The runner removes the fixture. The version `1.0.0.0` is reserved here for validation. Assign a unique, monotonically increasing Store package version before first submission.
- **Microsoft Store read-only access** runs by dispatch on `main` after environment approval. It exchanges an OIDC assertion for a Store access token and checks the exact product ID, package name, publisher and package family via the application GET endpoint. Optional CLI verification downloads the pinned Microsoft Store CLI v0.4.4, configures it using the short-lived assertion and runs `apps get`. Both checks suppress credential values and full account responses. [Microsoft Store GET API](https://learn.microsoft.com/en-us/windows/uwp/monetize/get-an-app) · [Microsoft Store Developer CLI](https://github.com/microsoft/msstore-cli/tree/v0.4.4)

Run the offline checks with `python3 -B -m unittest discover -s packaging/microsoft-store`. On Windows with the Windows SDK installed, run `pwsh -NoProfile -File packaging/microsoft-store/Test-MsixPackaging.ps1`.

## One-time Microsoft authorization (no paid Azure subscription required)

An individual Partner Center account does **not** require a paid Azure subscription or credit card:

- **Manual Partner Center submission (zero Entra/API setup):** You can upload a qualified, WACK-tested MSIX directly in Partner Center without creating an Entra app or running API automation. Microsoft requires the initial submission and age-rating questionnaire to be completed in Partner Center anyway.
- **Optional CI read-only / future API automation (Entra ID Free, $0):** If you choose to automate checks via CI, associate a **Microsoft Entra ID Free** directory (no paid Azure subscription or payment method is required) in [Partner Center](https://partner.microsoft.com/dashboard) under **Account settings → Tenants**, then register a dedicated app under **User management → Microsoft Entra applications** with the **Manager** role and zero unrelated Graph or Azure resource permissions.
- **Retry discipline:** Do **not** re-run `microsoft-store-access.yml` or retry Partner Center API calls after an `HTTP 401 Unauthorized` response until the Partner Center tenant association and Entra application Manager role are actually changed and verified. [Associate a tenant](https://learn.microsoft.com/en-us/windows/apps/publish/partner-center/associate-existing-azure-ad-tenant-with-partner-center-account) · [Manage Entra apps](https://learn.microsoft.com/en-us/windows/apps/publish/partner-center/manage-azure-ad-applications-in-partner-center) · [Store API prerequisites](https://learn.microsoft.com/en-us/windows/uwp/monetize/create-and-manage-submissions-using-windows-store-services)

On that Entra app registration, add a federated credential for GitHub Actions with issuer `https://token.actions.githubusercontent.com`, audience `api://AzureADTokenExchange` and subject `repo:Apdelrahman1911/mobile-release-kit:environment:microsoft-store-verification`. This matches a deployment constrained by GitHub to the protected `main` branch, with an owner review and administrative bypass disabled. The registered app's **Application (client) ID** and the **Directory (tenant) ID** are public identifiers used to finish the GitHub configuration. The numeric seller ID is under Partner Center account identifiers and is used by the CLI. [GitHub to Entra OIDC](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-azure)

| Environment key | Type | Used for |
| --- | --- | --- |
| `MICROSOFT_STORE_PRODUCT_ID` | Variable | Configured Store product. |
| `MICROSOFT_TENANT_ID` | Variable | Associated Entra tenant. |
| `MICROSOFT_CLIENT_ID` | Variable | Partner Center automation app registration. |
| `MICROSOFT_SELLER_ID` | Variable | Optional CLI verification. |
| `MICROSOFT_AUTH_MODE` | Variable | Defaults to `oidc`. Set to `client-secret` only if federation is unavailable. |
| `MICROSOFT_CLIENT_SECRET` | Secret | REST fallback only. Use a short expiry and enter the value directly into the protected environment with `gh secret set MICROSOFT_CLIENT_SECRET --env microsoft-store-verification` via stdin or the hidden prompt. |

Dispatch the access check with `gh workflow run microsoft-store-access.yml --ref main -f verify_cli=true` after adding the three verified identifiers. The environment reviewer approves the job in GitHub. Use `verify_cli=false` for the REST fallback. Microsoft documents Manager for these APIs, so the read-only boundary is enforced by the workflow's operations and the protected environment.

## Windows distribution decision: Option A (MSIX) vs Option B (Store MSI/EXE)

**Recommended Microsoft Store channel for `9NC323KV4W9D`: Option A (MSIX).** Keep the existing standalone WiX MSI strictly for direct/enterprise GitHub Releases once a trusted Authenticode certificate (`#22`/`#32`) is acquired.

| Area | Option A: Store MSIX (Recommended for Store) | Option B: Microsoft Store Win32 MSI/EXE (Not recommended for Store) | Standalone Direct MSI (GitHub Releases) |
| --- | --- | --- | --- |
| Identity & registration | Directly matches the already-registered MSIX/PWA product `9NC323KV4W9D` (`Abdelrahmanfahmyawad.MobileReleaseKit`). | Requires a Win32 MSI/EXE Store product type rather than the existing MSIX registration. | Uses the repository's WiX `UpgradeCode` and per-machine `Program Files` layout. |
| Signing cost & trust | **$0 signing cost:** Microsoft strips any test signature and signs the MSIX with Microsoft Store certification signing automatically. | **Paid Authenticode CA cert required:** Microsoft does not sign Store Win32 MSI/EXE installers; the publisher must sign the MSI and every inner PE binary with a Microsoft Trusted Root CA cert. | Requires trusted, timestamped Authenticode (`#22`/`#32`) before public release. |
| Binary hosting | Hosted and delivered by Microsoft Store CDN with automatic differential updates. | Developer must self-host a stable, versioned HTTPS installer URL (and maintain SHA-256 / silent-install flags). | Hosted on GitHub Releases with SHA-256 checksums and attestations. |
| Runtime & privilege boundary | `WindowsApps` is OS-immutable (`runFullTrust` at Medium IL, zero SYSTEM custom action required). Needs an as-invoker Store runtime reading immutable package files + per-user app data. | Still requires an elevated `SYSTEM` MSI install/upgrade transaction and separate uninstall/rollback ownership. | Uses the audited non-impersonating `SYSTEM` custom action (`MrkInstallerTransaction.dll`) and retained runtime generations. |
| CLI (`mrk`) exposure | Supported via `<uap5:AppExecutionAlias Alias="mrk.exe" />` once `mrk.exe` is staged into the Store package (kept out of the inert validation fixture until the binary exists). | Requires installer `PATH` modification or per-machine shims. | Installed under the versioned per-machine directory (tracked in `#80`). |
| Update, uninstall & rollback | OS-managed atomic install, update, clean uninstall, and per-user data isolation. | Depends on MSI silent upgrade/uninstall exit codes and custom rollback logic. | WiX major upgrade + retained runtime generations outside uninstall rollback. |

WindowsApps package content is immutable. The current elevated transaction and protected Program Files publication cannot be carried into the Store package as-is. The fixture proves the package shape. A Store candidate still requires a qualified, standard-user runtime, WACK validation, and lifecycle verification on the exact app build. Windows-specific restrictions on Apple provisioning and native services must also be reflected in the listing. [Existing Windows packaging](../desktop/packaging/windows/README.md) · [Microsoft desktop MSIX preparation](https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-prepare) · [MSIX runtime behavior](https://learn.microsoft.com/en-us/windows/msix/desktop/desktop-to-uwp-behind-the-scenes)

## Listing draft

The structured, validated Partner Center draft metadata is stored in [listing-draft.json](../packaging/microsoft-store/listing-draft.json) (with `submission_enabled: false`) and verified offline by `python3 -B packaging/microsoft-store/verify.py listing`.

- **Name** Mobile Release Kit
- **Category proposal** Developer tools
- **Pricing** Free
- **Description** Mobile Release Kit helps developers prepare Android and iOS releases. Organize release inputs and review project configuration, store metadata, and build artifacts in one desktop workspace. Some operations depend on platform tools and connected store accounts.

Review the description against the qualified Windows feature set. Use the [project support page](../SUPPORT.md) as the basis for support metadata. Before submission, capture at least one screenshot from the real Windows candidate with sample data. Confirm privacy and support URLs, age ratings, category, markets, pricing and certification notes in Partner Center. [Store listing requirements](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/add-and-edit-store-listing-info)

## Future submission sequence

Submission automation is disabled. After explicit authorization and a qualified Windows candidate, complete the initial Partner Center submission and age-rating questionnaire as required by Microsoft. Design subsequent automation as a manual dispatch on protected main with a separate write-authorized environment and an approval tied to the exact candidate. Consume the frozen, WACK-tested MSIX and verify its commit, tree, Store version, identity, SHA-256 and size before any upload. Resolve and record the submission ID and its status, reconcile retries against the same bytes, and gate certification commit separately from package upload. Check the returned submission status and preserve the receipt for any authorized release step. [Microsoft submission API workflow](https://learn.microsoft.com/en-us/windows/uwp/monetize/manage-app-submissions)
