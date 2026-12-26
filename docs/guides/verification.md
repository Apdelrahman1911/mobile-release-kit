# Verify your desktop download

Download the installer and **SHA256SUMS** from the same desktop release on the project's GitHub Releases page. Copy the full source commit from the release notes. Verify the checksum file itself first. Substitute the commit for SOURCE_SHA and the actual download filename for FILE.

```text
gh attestation verify SHA256SUMS -R Apdelrahman1911/mobile-release-kit --source-ref refs/heads/main --source-digest SOURCE_SHA --deny-self-hosted-runners --signer-workflow Apdelrahman1911/mobile-release-kit/.github/workflows/desktop-draft-release.yml
gh attestation verify FILE -R Apdelrahman1911/mobile-release-kit --source-ref refs/heads/main --source-digest SOURCE_SHA --deny-self-hosted-runners --signer-workflow Apdelrahman1911/mobile-release-kit/.github/workflows/WORKFLOW
```

Replace WORKFLOW with:
- `macos-release-linux.yml` for macOS `.dmg`, `.pkg`, or `RELEASE-MANIFEST.json`
- `windows-production-qualification.yml` for Windows `.msi` or `.msix`
- `desktop-linux-installer-candidate.yml` for Linux `.deb`, `.rpm`, or portable `.tar.gz`

Use GitHub CLI with attestation support. For older macOS-only releases (`desktop-v0.2.13`), use the signer and instructions in that release's notes. You can also verify an entire download directory automatically with `desktop/tools/verify_release_attestations.sh DIR SOURCE_SHA`.

Compare the entire 64-character SHA-256 digest with the line for the exact filename in the verified SHA256SUMS.

| System | Command for your download |
| --- | --- |
| macOS | `shasum -a 256 "FILE"` |
| Windows PowerShell | `Get-FileHash -Algorithm SHA256 -LiteralPath "FILE"` |
| Ubuntu | `sha256sum -- "FILE"` |

With all listed assets in one directory, Ubuntu also supports `sha256sum --strict -c SHA256SUMS` and macOS supports `shasum -a 256 -c SHA256SUMS`. Stop before installation if a digest or attestation fails.

If the release separately provides **SHA256SUMS.asc** and a trusted release-key fingerprint, import the independently verified public key and run `gpg --verify SHA256SUMS.asc SHA256SUMS`. GitHub build provenance is required for combined desktop drafts whether or not the supplemental signature exists.
