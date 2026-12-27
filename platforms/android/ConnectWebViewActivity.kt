// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Drop-in Android Activity hosting the unified AutoYou Connect Rust engine
// (`build-android.sh` -> `uniffi.autoyou_connect_ffi`) inside a loopback-bound
// WebView with WebRTC voice/video, bidirectional file transfers, spaces, and
// `autoyou-connect://connect` intent handling.

package me.autoyou.connect

import android.annotation.SuppressLint
import android.content.Intent
import android.os.Bundle
import android.webkit.PermissionRequest
import android.webkit.WebChromeClient
import android.webkit.WebView
import androidx.activity.ComponentActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import org.json.JSONArray
import uniffi.autoyou_connect_ffi.AppEngine
import uniffi.autoyou_connect_ffi.startApp
import java.io.File

class ConnectWebViewActivity : ComponentActivity() {
    private var engine: AppEngine? = null
    private lateinit var webView: WebView

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        webView = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.mediaPlaybackRequiresUserGesture = false
            webChromeClient = object : WebChromeClient() {
                override fun onPermissionRequest(request: PermissionRequest) {
                    val host = request.origin?.host
                    if (host == "127.0.0.1" || host == "localhost") {
                        request.grant(request.resources)
                    } else {
                        request.deny()
                    }
                }
            }
        }
        setContentView(webView)

        lifecycleScope.launch {
            val stateDir = File(filesDir, "me.autoyou.connect").apply { mkdirs() }
            val started = startApp(stateDir = stateDir.absolutePath, network = "public")
            engine = started
            val url = started.startLocalUi()
            webView.loadUrl(url)
            forwardDeepLink(intent)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        forwardDeepLink(intent)
    }

    private fun forwardDeepLink(intent: Intent?) {
        val link = intent?.data?.toString() ?: return
        if (!link.lowercase().startsWith("autoyou-connect://")) return
        val safeArg = JSONArray().put(link).toString()
        webView.post {
            webView.evaluateJavascript("window.__aycOpenLink && window.__aycOpenLink($safeArg[0]);", null)
        }
    }

    override fun onDestroy() {
        val current = engine
        engine = null
        if (current != null) {
            lifecycleScope.launch { current.shutdown() }
        }
        super.onDestroy()
    }
}
