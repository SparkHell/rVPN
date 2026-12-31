# rVPN for Android

The Flutter dashboard controls a Kotlin foreground VPN service. The service owns the TUN file descriptor and the Rust session. Flutter reads status and byte counters on resume and once per second while visible. It does not handle packets.

## Build

Use Linux or macOS with Flutter 3.44.4, Rust 1.100.0 via rustup, a Gradle-compatible JDK, Android SDK 36, build tools 36.0.0 and NDK 28.2.13676358. Set ANDROID_HOME if the SDK is outside ~/Android/Sdk. The current build targets Android 8 or later on ARM64.

Run from the repository root.

```sh
(cd rvpn && rustup target add aarch64-linux-android)
./app/build-android.sh
```

The script builds the optimized Rust core and packages a debug APK in `app/build/app/outputs/flutter-apk/app-debug.apk`. For Flutter development run `./app/build-android.sh --core-only` before `cd app && flutter run`. Rebuild the native library after Rust changes. The build script checks the packaged Rust library and JNI exports. The debug APK uses a development signing identity. Release builds require separate signing.

## GitHub Actions

[Android APK](https://github.com/SparkHell/rVPN/actions/workflows/android.yml) runs independently of desktop builds on relevant pushes to main and pull requests. Use **Run workflow** to build a branch manually. The job runs Flutter analysis, widget tests and Rust host tests before packaging the Android ARM64 debug APK and verifying its signature and JNI exports.

Download the **rvpn-android-arm64-debug** artifact from a successful run within 14 days. After extraction, run `sha256sum -c SHA256SUMS.txt` in the extracted directory. Hosted runners generate temporary debug signing keys, so Android may reject an in-place upgrade from another run. Uninstalling the previous build deletes its local identity and profile.

## Connect

1. Copy a trusted server's version 1 `rVPN://` deployment link. Importing another link replaces the active server. The client keeps its identity in Android private storage and shows only its public key. Imports write the new bundle to the inactive file before replacing the profile. An interrupted import leaves the previous profile usable. The original preferences and server.json remain readable on upgrade.
2. Compare the displayed server fingerprint with one supplied independently by the operator. The signed prekey validates the bundle internally. It cannot authenticate the origin of the link.
3. If the server requires client registration, copy the client public key and register it with the operator.
4. Tap **连接** and approve the system VPN request. A connected state requires an assigned address and an established Android interface. The client uses the server's IPv4 DNS settings.
5. Stop from the dashboard or Android VPN settings. The foreground notification also offers a disconnect action when notifications are allowed. On Android 13 and later, enable notifications in system settings to see it.

This version supports one server and an IPv4 default route. The client app is excluded from the VPN to avoid routing its own upstream sockets into the tunnel. IPv6 forwarding, split tunneling and always-on mode are not enabled. The interface stays installed during automatic reconnects but stops when the service exits.

## Checks

```sh
(cd rvpn && cargo test --locked --profile ci-test -p rvpn-mobile --features android-direct-tun --lib)
(cd app && flutter analyze && flutter test)
```

On a device, check denial and approval of VPN permission, DNS, the public IPv4 exit, both traffic counters, reopening the UI, Wi-Fi to mobile handoff, revocation, disconnect and reconnect. The Flutter test uses a mock platform channel.
