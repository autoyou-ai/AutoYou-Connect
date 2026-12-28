# Android

`build-android.sh` cross-compiles `autoyou-connect-ffi` for arm64-v8a,
armeabi-v7a and x86_64 with `cargo ndk` and generates the Kotlin API
(`uniffi.autoyou_connect_ffi`). Add the output to a library module:

```kotlin
// build.gradle.kts of the module
dependencies { implementation("net.java.dev.jna:jna:5.14.0@aar") }
```

```kotlin
val node = startNode(NodeConfig(stateDir = context.filesDir.resolve("connect").path,
    name = "Pixel", network = "public", port = 0u, accept = true))
val session = node.join(link, password = null, totp = null)   // autoyou-connect://connect#t=…
session.sendChat("hi")
val url = session.forward("web", "127.0.0.1:0")               // load in a WebView
while (true) { val event = session.nextEvent() ?: break /* closed */ }
```

In Kotlin, call `session.disconnect()` to end the peer connection. Use
`session.close()` to release the native handle. The generated exception
exposes the failure text as `detail` and keeps Kotlin's standard `message`.

For the full app behaviour (spaces, reconnection, the same command API the
desktop UI uses), start the app engine instead and drive it with JSON:

```kotlin
installAndroidCredentials(KeystoreCredentials(context.applicationContext))
val app = startApp(stateDir = context.filesDir.resolve("connect").path, network = "public")
val invite = app.call("invite", "{}")                       // {"link": "autoyou-connect://connect#t=…", …}
app.call("join", """{"link": "$link"}""")
while (true) { val event = app.nextEvent() ?: break }       // chat, call, presence, …
```

* Route `autoyou-connect://connect` intents (the AutoYou app already owns the
  `autoyou` scheme) to `node.join(intent.data.toString(), …)` or
  `app.call("join", …)`.
* To embed the shared UI in your own Android app,
  use [`src/main/java/me/autoyou/connect/ConnectWebViewActivity.kt`](src/main/java/me/autoyou/connect/ConnectWebViewActivity.kt), which calls
  `app.startLocalUi()` and hosts the UI in a `WebView` with camera and microphone
  permission handling.
  The sample includes a manifest and lifecycle handling. Supply your own
  application identity and signing configuration for distribution.
* Voice/video: use the platform WebRTC stack and carry its offer/answer
  with `session.sendCallEvent("""{"event":"media_signal",…}""")`.
* Keep `stateDir` inside app storage; seal `identity.key` with the Android
  Keystore in the app layer.

## Bluetooth on Android

The sample supports invitation links and Local Pair. It hides Bluetooth Pair
because Android needs its own GATT adapter. The library keeps the shared
Bluetooth framing and target checks separate from the operating system adapters.

## Build the sample

Install JDK 17, the Android SDK for API 35, the NDK and Gradle 8.11.1.
From this directory run `sh build-android.sh`, then `gradle assembleDebug`.
The sample limits cleartext WebView traffic to the local dashboard and requests
camera or microphone access only for that dashboard's origin.

The sample installs its Android Keystore credential adapter before starting
the engine. Custom Activities should install the adapter once per process.
The key stays in Android Keystore. Only the sealed pairing password and its
initialization vector are written to private preferences.
