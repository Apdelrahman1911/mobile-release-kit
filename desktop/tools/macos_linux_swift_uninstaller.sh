#!/bin/bash
# Build the guided uninstaller (desktop/native/macos-uninstaller/main.swift) on
# Linux as one universal arm64 + x86_64 Mach-O, like the osacompile applet it
# replaces. Needs ios-on-linux setup-apple-sdk (apple-clt, install_swift: 'true'),
# which exports SWIFTC and SWIFT_MACOS_{ARM64,X86_64}_FLAGS. Unsigned output; the
# caller signs the bundle with one identifier for both slices.
set -euo pipefail
[ "$#" -eq 1 ] || { echo "usage: $0 OUTPUT" >&2; exit 64; }
out="$1"
src="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../native/macos-uninstaller" && pwd -P)/main.swift"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
for arch in arm64 x86_64; do
  flags_var="SWIFT_MACOS_$( [ "$arch" = arm64 ] && echo ARM64 || echo X86_64 )_FLAGS"
  mkdir "$scratch/$arch"
  # Same output basename per slice, so both carry the same default identifier.
  echo "swiftc $arch ($flags_var)"
  status=0
  # shellcheck disable=SC2086
  "$SWIFTC" ${!flags_var} -swift-version 6 -O -whole-module-optimization -no-stdlib-rpath -no-toolchain-stdlib-rpath -module-cache-path "$scratch/mc-$arch" \
    -framework AppKit -framework Foundation "$src" -o "$scratch/$arch/applet" || status=$?
  [ "$status" -eq 0 ] || { echo "::error::swiftc $arch exited $status"; exit 1; }
  [ -s "$scratch/$arch/applet" ] || { echo "::error::swiftc $arch wrote no binary"; exit 1; }
done
lipo="${LLVM_LIPO:-llvm-lipo-18}"
"$lipo" -create "$scratch/arm64/applet" "$scratch/x86_64/applet" -output "$out"
chmod 0755 "$out"
archs="$("$lipo" -archs "$out" | tr ' ' '\n' | grep . | sort | tr '\n' ' ')"
echo "archs: $archs"
[ "$archs" = "arm64 x86_64 " ] || { echo "::error::universal uninstaller has archs '$archs'"; exit 1; }
for arch in arm64 x86_64; do
  libs=$(llvm-objdump-18 --macho --dylibs-used --arch "$arch" "$out" | tail -n +2 | awk '{print $1}')
  echo "$arch:"; echo "$libs" | sed 's/^/  /'
  if echo "$libs" | grep -v -E '^(/usr/lib/|/System/Library/)' | grep -q .; then
    echo "::error::$arch slice links outside /usr/lib and /System/Library"; exit 1; fi
  hdrs="$(llvm-objdump-18 --macho --private-headers --arch "$arch" "$out")"
  if grep -Eq '^[[:space:]]+cmd[[:space:]]+LC_RPATH[[:space:]]*$' <<< "$hdrs"; then
    echo "::error::$arch slice carries LC_RPATH"; exit 1; fi
done
