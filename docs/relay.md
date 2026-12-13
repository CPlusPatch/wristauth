# Phone relay

The `android/mobile` app receives the push from the host and forwards the bytes to the watch. It doesn't parse, store or show the message.

## Set up

1. Install the ntfy Android app and point it at your server. It acts as the UnifiedPush distributor. If your server needs login to read `up*` topics, add your user in the app's settings.
2. Install the wristauth relay app on the phone and the wristauth app on the watch ([Installing the Android apps](install-android.md)).
3. Open the relay app and pick the ntfy app if it asks for a distributor.
4. Copy the endpoint it shows. `wristauth enroll --endpoint` takes this URL.

The relay app also lists the watches it can reach. If it says no watch is reachable, check that the watch app is installed and paired with the phone. A push that arrives while no watch is reachable is dropped, and the host falls back to the password.

## Check it by hand

Post a message to the endpoint:

```sh
curl -d '{"v":1,...}' https://ntfy.example/upXXXX
```

The watch logs why it drops a message, like `dropped invalid message: MALFORMED` for the body above:

```sh
adb -s <watch> logcat -s wristauth
```
