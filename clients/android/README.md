# Beam Android client

Native Android client for `beam`. The Rust tunnel runs in the isolated `:vpn`
process. The UI is Kotlin with XML layouts and Material 3.

Current release: `2.0.0`. Release APKs are signed with the persistent release
keystore. The app imports `vless://` and `beam2://` profiles, uses full-cone
UDP over Beam v2, and applies the 45 s active / 120 s screen-off mobile
keepalive; the client heavy-socket budget is shared `12 MiB` receive /
`1.5 MiB` send. CI: 6/6 workflows passed on the `2.0.0` version bump commit.

Closing the UI does not stop the tunnel. The `:vpn` process keeps the engine and
the foreground notification. The UI binds to it only while it is visible.

## What is in this module

| Path | Purpose |
|---|---|
| `app/src/main/java/com/beam/android/ui/` | Dashboard, Profiles, Settings, QR scanner |
| `app/src/main/java/com/beam/android/tile/` | Quick Settings tile |
| `app/src/main/java/com/beam/android/vpn/` | `VpnService`, network monitor, notification |
| `app/src/main/java/com/beam/android/storage/` | Keystore-encrypted profile store, settings store |
| `app/src/main/aidl/com/beam/android/ipc/` | AIDL contract between the UI and `:vpn` |
| `app/src/main/res/` | Layouts, drawables, themes, strings |

## Requirements

- JDK 17.
- Android SDK 35 and build tools 35.
- Android NDK r27c.
- Rust target `aarch64-linux-android`.
- A device with Android 12 or later on arm64-v8a.

## Set up the toolchain

Run the setup script one time. It adds the Rust target and checks the SDK, the
NDK and the JDK:

```bash
./scripts/android-setup-local.sh
```

To build by hand, export the same paths:

```bash
export ANDROID_HOME="$HOME/Android/Sdk"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
```

## Build and install

```bash
./scripts/android-build.sh --debug --install
```

The script does four steps:

1. It cross-compiles `libbeam_android.so` for arm64.
2. It copies the library to `app/src/main/jniLibs/arm64-v8a/`.
3. It builds the APK with Gradle.
4. With `--install`, it runs `adb install -r` on the connected device.

To use Gradle only, put the native library in `app/src/main/jniLibs/arm64-v8a/`
first:

```bash
cd clients/android
./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

## Update an installed app

The app on the device is signed with the persistent CI release keystore. A
local build uses a different key. Android refuses to replace the installed app
with a build that has a different signature, and the error is
`INSTALL_FAILED_UPDATE_INCOMPATIBLE`. The only workaround is an uninstall, and
an uninstall deletes the app data.

To update an installed app, use the CI artifact:

1. Push the commit to `main`. The `android-build.yml` workflow starts.
2. Download the `beam-android-apk` artifact from the run.
3. Run `adb install -r app-release.apk`.

The version code is derived from the semantic version (`major * 1_000_000 + minor * 10_000 + patch * 100`, e.g., `2.0.0` -> `2000000`) across both CI workflows and GitHub Releases, so Release APKs always upgrade cleanly over older installs without losing saved profiles.

A local build is still correct for the emulator, and for a device without the
CI-signed app. To upgrade the CI-signed app from a local build, use the same
persistent release keystore on the local machine (kept outside the repository).

## First run

1. Open **Profiles**.
2. Tap the add button and paste a `vless://` or `beam2://` link, or tap the QR
   button and scan the QR code.
3. Tap the profile. The check mark shows the active profile.
4. Open **Dashboard** and tap **Connect**.
5. Accept the Android VPN dialog.

The list shows only the profile name and `server:port`. The app does not show or
log the UUID, the SNI or the private key.

## Battery, Doze and Samsung One UI

The app holds no WakeLock and runs no background timer. The dashboard polls
telemetry every 4 seconds only while it is visible and connected.

Android can still pause a background app. Do these steps on the device:

1. Open **Settings**, then **System**, then the **Always-on VPN** row in the app.
2. Enable **Always-on VPN** for beam.
3. Enable **Block connections without VPN**. This is the kill-switch.
4. Open the **Unrestricted battery** row in the app and allow unrestricted use.

Samsung One UI adds a second limit:

1. Open **Settings**, then **Battery**, then **Background usage limits**.
2. Open **Never sleeping apps**.
3. Add beam.

Check the state with:

```bash
adb shell dumpsys deviceidle whitelist | grep com.beam.android
```

## Quick Settings tile and restart

- Add the **beam** tile from the Quick Settings edit screen.
- Tap the tile to connect or disconnect with the active profile.
- The tile opens the app when no profile is active or VPN consent is missing.
- Enable **Start on boot** in Settings to reconnect after a reboot. Note:
  Android 12+ background foreground-service restrictions can block
  `BOOT_COMPLETED` starts on some OEMs, so enabling Android's **Always-on VPN**
  (with kill-switch) is the guaranteed reboot path.

## Test and profile

```bash
cd clients/android
./gradlew testDebugUnitTest lintDebug
```

```bash
# Memory of the tunnel process, target 20 to 30 MiB typical
adb shell dumpsys meminfo com.beam.android:vpn

# Zero idle wakeups during Doze
adb shell dumpsys batterystats --reset
adb shell dumpsys deviceidle force-idle
adb shell dumpsys batterystats | grep -A 20 "com.beam.android"

# Tunnel state changes
adb logcat -s BeamVpnService beam
```

Connect and disconnect lines come from the `beam` tag. The `BeamVpnService`
tag carries warnings, errors, and the retry notice.

Do not key monitoring on the VPN network id. Each reconnect gets a new id, so
a monitor that follows it loses the tunnel. The app tracks its own handle and
reports the state through the `beam` tag.

## Known limits

- Only the `arm64-v8a` ABI is built for release (`x86_64` is added only for the
  CI KVM emulator via `-Pbeam.includeX86_64=true`).
- Concurrent TCP capacity scales automatically with device RAM (`128` flows on
  devices under 6 GiB RAM, `256` flows on 6 GiB+ devices with halved buffers
  above 128 flows). Well-known push ports (`1883`, `5222`, `5223`, `5228`–`5230`,
  `8883`) are exempt from idle eviction, and the DoH cache holds up to `512`
  entries. `app/src/test/resources/mobile-limits.json` pins these numbers: the
  Kotlin and Rust parity tests read it, so a limit change on either side fails
  until the code and the table agree again.
- The TUN interface uses `198.19.0.1/30`. Profiles advertise the private
  interceptor DNS peer `198.19.0.2` and use the built-in DoH interceptor when a
  DoH URL is configured; a blank DoH URL disables the interceptor and
  advertises `1.1.1.1`, so DNS routes as UDP/53 over the tunnel. The interface
  name comes from `VpnService.Builder`, not from the
  config JSON: the kernel name is fixed before `detachFd()`. A bypass CIDR that
  covers `198.19.0.0/30` or the active TUN DNS IPv4 is ignored, so the DNS
  server can never be bypassed. Settings rejects CIDRs that overlap the TUN
  subnet or the active DNS address.
  Android 12 (API 31–32) has no route exclusion; the app adds the complementary
  IPv4 routes instead and drops IPv6 bypass CIDRs on that API level.
- Split tunneling covers this app and the bypass CIDRs. Per-app proxy is not
  included.
- The native library (`beam-core`) parses `vless://` links strictly. The plain
  URI fallback runs only when `libbeam_android.so` is unavailable.
- The Kotlin link validator checks `beam2://` structure and the required
  certificate pin. A `beam2://` profile sends `v2_uri` and uses the built-in
  DoH interceptor when a DoH URL is set; a blank DoH URL advertises `1.1.1.1`.
