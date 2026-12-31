#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}
export ANDROID_HOME="$sdk"
ndk=${ANDROID_NDK_HOME:-$sdk/ndk/28.2.13676358}
case "$(uname -s)" in
    Linux) host=linux-x86_64 ;;
    Darwin) host=darwin-x86_64 ;;
    *) echo "Use Linux or macOS to cross-compile Android" >&2; exit 1 ;;
esac
bin="$ndk/toolchains/llvm/prebuilt/$host/bin"
export CC_aarch64_linux_android="$bin/aarch64-linux-android26-clang"
export AR_aarch64_linux_android="$bin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
test -x "$CC_aarch64_linux_android" || { echo "Missing Android NDK at $ndk" >&2; exit 1; }
(
    cd ../rvpn
    cargo build --locked -p rvpn-mobile --features android-direct-tun --target aarch64-linux-android --release --target-dir target
)
out=android/app/src/main/jniLibs/arm64-v8a
mkdir -p "$out"
cp ../rvpn/target/aarch64-linux-android/release/librvpn_mobile.so "$out/"
"$bin/llvm-strip" --strip-unneeded "$out/librvpn_mobile.so"
if [[ ${1:-} != --core-only ]]; then
    if [[ -z ${JAVA_HOME:-} ]] && ! command -v javac >/dev/null; then
        for compiler in "$HOME"/Android/jdk/usr/lib/jvm/*/bin/javac; do
            if [[ -x "$compiler" ]]; then
                export JAVA_HOME="${compiler%/bin/javac}"
                export PATH="$JAVA_HOME/bin:$PATH"
                break
            fi
        done
    fi
    flutter build apk --debug --target-platform android-arm64
    LLVM_NM="$bin/llvm-nm" ./check-apk.sh
fi
