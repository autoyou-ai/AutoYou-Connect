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

For the full app behaviour (spaces, reconnection, the same command API the
desktop UI uses), start the app engine instead and drive it with JSON:

```kotlin
val app = startApp(stateDir = context.filesDir.resolve("connect").path, network = "public")
val invite = app.call("invite", "{}")                       // {"link": "autoyou-connect://connect#t=…", …}
app.call("join", """{"link": "$link"}""")
while (true) { val event = app.nextEvent() ?: break }       // chat, call, presence, …
```

* Route `autoyou-connect://connect` intents (the AutoYou app already owns the
  `autoyou` scheme) to `node.join(intent.data.toString(), …)` or
  `app.call("join", …)`.
* To embed the shared UI in your own Android app,
  use [`ConnectWebViewActivity.kt`](ConnectWebViewActivity.kt), which calls
  `app.startLocalUi()` and hosts the full UI inside a camera/microphone/file-chooser
  `WebView`.
  Supply the host application, manifest, permissions, lifecycle integration and
  signing separately. This directory is not a standalone installable APK project.
* Voice/video: use the platform WebRTC stack and carry its offer/answer
  with `session.sendCallEvent("""{"event":"media_signal",…}""")`.
* Keep `stateDir` inside app storage; seal `identity.key` with the Android
  Keystore in the app layer.

Status: the scripts and API are written against the Windows-verified crate;
an Android build has not been run yet.
