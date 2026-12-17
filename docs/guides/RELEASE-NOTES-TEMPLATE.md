# Mobile Release Kit {{version}}

Source commit `{{source}}`.

## Highlights

Draft editor checklist — add the user-visible changes and the qualification results for this exact source before publication.

## Platforms and capabilities

| Download | Target | Producer evidence |
| --- | --- | --- |
| Install and Remove DMGs + `RELEASE-MANIFEST.json` | Apple Silicon, macOS 26+ (signed & notarized) | [macOS run](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/{{macos}}) |
| MSI + unsigned Store-ready MSIX | Windows 10/11 x64 with WebView2 Evergreen | [Windows run](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/{{windows}}) |
| `.deb`, `.rpm`, and portable `.tar.gz` | Linux x86_64 (Ubuntu/Debian, Fedora/RHEL/AlmaLinux, Arch/openSUSE) | [Linux run](https://github.com/Apdelrahman1911/mobile-release-kit/actions/runs/{{linux}}) |

Use the platform guides for [macOS](https://github.com/Apdelrahman1911/mobile-release-kit/blob/{{source}}/docs/guides/macos.md), [Windows](https://github.com/Apdelrahman1911/mobile-release-kit/blob/{{source}}/docs/guides/windows.md) and [Linux](https://github.com/Apdelrahman1911/mobile-release-kit/blob/{{source}}/docs/guides/linux.md).

## Install and verify

Verify SHA256SUMS with `gh attestation verify SHA256SUMS -R Apdelrahman1911/mobile-release-kit --source-digest {{source}} --signer-workflow Apdelrahman1911/mobile-release-kit/.github/workflows/desktop-draft-release.yml`. Verify the installer against its platform workflow and compare its SHA-256 with the entry below. Follow the [verification commands](https://github.com/Apdelrahman1911/mobile-release-kit/blob/{{source}}/docs/guides/verification.md) before opening the installer.

## Upgrade notes

Save work and quit before upgrading. Draft editor — list tested predecessor versions, migration behavior and recovery steps for this release.

## Known limitations

Draft editor — record unsupported features, unverified journeys and outstanding physical-device checks per platform. Include the qualified capability matrix for this version.

## Checksums

```text
{{checksums}}
```
