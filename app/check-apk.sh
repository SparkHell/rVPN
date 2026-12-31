#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
apk=${1:-build/app/outputs/flutter-apk/app-debug.apk}
tmp=$(mktemp -d)
trap 'rm -f "$tmp/core.so" "$tmp/symbols"; rmdir "$tmp"' EXIT
unzip -p "$apk" lib/arm64-v8a/librvpn_mobile.so > "$tmp/core.so"
cmp "$tmp/core.so" android/app/src/main/jniLibs/arm64-v8a/librvpn_mobile.so
"${LLVM_NM:-nm}" -D --defined-only "$tmp/core.so" > "$tmp/symbols"
bridge=android/app/src/main/kotlin/com/rvpn/client/core/RustVPNCore.kt
count=0
while read -r name; do
    grep -q " Java_com_rvpn_client_core_RustVPNCore_${name}$" "$tmp/symbols" || {
        echo "Missing JNI export: $name" >&2
        exit 1
    }
    count=$((count+1))
done < <(sed -n 's/.*external fun \([a-zA-Z0-9]*\)(.*/\1/p' "$bridge")
test "$count" -gt 0
echo "Verified $count Android JNI exports"
