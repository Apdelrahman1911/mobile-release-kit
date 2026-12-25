#!/usr/bin/env bash
# Verify that every file in DIR has a GitHub build-provenance attestation signed
# by its platform producer workflow on a GitHub-hosted runner, from main at
# SOURCE_SHA, and whose subject digest is the file's own SHA-256. Also checks the
# files against DIR/SHA256SUMS when it is present. Exits non-zero on the first gap.
# Usage: verify_release_attestations.sh DIR SOURCE_SHA   (GH_TOKEN and GITHUB_REPOSITORY set)
set -euo pipefail
dir=$1; source_sha=$2
[[ $source_sha =~ ^[0-9a-f]{40}$ ]] || { echo "source SHA must be 40 hex digits" >&2; exit 2; }
repo=${GITHUB_REPOSITORY:?}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cd "$dir"
if [[ -f SHA256SUMS ]]; then sha256sum --strict -c SHA256SUMS; fi

multi_platform=false
for probe in *.deb *.rpm *-linux-*.tar.gz *.msi *.msix; do
  if [[ -f "$probe" ]]; then
    multi_platform=true
    break
  fi
done

signer_for() {
  case "$1" in
    *.dmg|*.pkg|RELEASE-MANIFEST.json)
      echo "$repo/.github/workflows/macos-release-linux.yml"
      ;;
    *.deb|*.rpm|*-linux-*.tar.gz)
      echo "$repo/.github/workflows/desktop-linux-installer-candidate.yml"
      ;;
    *.msi|*.msix)
      echo "$repo/.github/workflows/windows-production-qualification.yml"
      ;;
    SHA256SUMS|SHA256SUMS.*)
      if [[ "$multi_platform" = true ]]; then
        echo "$repo/.github/workflows/desktop-draft-release.yml"
      else
        echo "$repo/.github/workflows/macos-release-linux.yml"
      fi
      ;;
    *)
      echo "unrecognized release asset for attestation routing: $1" >&2
      return 2
      ;;
  esac
}

count=0
for f in *; do
  [[ -f $f ]] || continue
  signer="$(signer_for "$f")"
  gh attestation verify "$f" --repo "$repo" \
    --signer-workflow "$signer" \
    --source-ref refs/heads/main --source-digest "$source_sha" \
    --deny-self-hosted-runners --format json > "$out/attestation.json"
  python3 -I - "$out/attestation.json" "$f" "$(sha256sum "$f" | cut -c1-64)" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1]))
digests = {s["digest"]["sha256"] for r in rows for s in r["verificationResult"]["statement"]["subject"]}
assert rows and sys.argv[3] in digests, f"{sys.argv[2]}: no verified attestation for its digest"
print(f"{sys.argv[2]}: {len(rows)} verified attestation(s) for sha256 {sys.argv[3]}")
PY
  count=$((count + 1))
done
(( count > 0 )) || { echo "no files to verify in $dir" >&2; exit 1; }
echo "all $count file(s) verified"
