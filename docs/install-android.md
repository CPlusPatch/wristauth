# Installing the Android apps

The phone runs the relay app (`android/mobile`) and the watch runs the wristauth app (`android/wear`). Both use the application ID `com.cpluspatch.wristauth` and must be signed with the same key, or the Wear Data Layer won't connect them.

## Build

```sh
nix build .#apk-wear-release .#apk-mobile-release
```

These are unsigned release builds. Use them on your devices: debug builds aren't compiled ahead of time and scroll at a few frames per second on the watch.

`.#apk-wear-debug` and `.#apk-mobile-debug` are signed with a throwaway key made during the build, so a rebuild can't update an installed debug app. They're meant for development.

## Sign

Create a keystore once and keep it outside the repo. Losing it means reinstalling both apps (see below).

```sh
mkdir -p ~/.config/wristauth
printf '%s' '<password>' > ~/.config/wristauth/keystore-pass
chmod 600 ~/.config/wristauth/keystore-pass
keytool -genkeypair -keystore ~/.config/wristauth/release.jks \
  -storepass:file ~/.config/wristauth/keystore-pass \
  -alias wristauth -keyalg EC -groupname secp256r1 -validity 10000 -dname CN=wristauth
```

`keytool` and `apksigner` are on the `PATH` in `nix develop .#android`.

Sign both APKs into a directory:

```sh
export WRISTAUTH_KEYSTORE=~/.config/wristauth/release.jks
export WRISTAUTH_KEYSTORE_PASS_FILE=~/.config/wristauth/keystore-pass
nix run .#sign-apks -- signed
```

In fish, use `set -x NAME value` instead of `export`.

Hosts check that the watch app is signed with this key at enrollment. Print its digest and put it in `[attestation] app_cert_sha256` on each host:

```sh
apksigner verify --print-certs signed/wristauth-wear-release.apk | grep 'SHA-256'
```

## Install

```sh
adb -s <phone> install -r signed/wristauth-mobile-release.apk
adb -s <watch> install -r signed/wristauth-wear-release.apk
```

Then set up the relay as in [Phone relay](relay.md).

> [!WARNING]
> An app signed with a different key can't be installed over the old one. You have to uninstall it first, which deletes the watch's pairings and gives the phone a new endpoint. Update `[push] endpoint` on each host and enroll again.

## Debugging the watch over Wi-Fi

Turn on developer options and wireless debugging on the watch ([Android docs](https://developer.android.com/training/wearables/get-started/debugging)). Under Wireless debugging, tap Pair new device and run:

```sh
adb pair <ip>:<pairing port>
adb connect <ip>:<port>
```

`adb pair` asks for the code the watch shows. `<port>` is the one on the Wireless debugging screen, not the pairing port. It changes when the watch restarts or wireless debugging is turned off, so run `adb connect` again then.
