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
import android.Manifest
import android.net.Uri
import android.webkit.WebViewClient
import android.webkit.WebResourceRequest
import androidx.activity.result.contract.ActivityResultContracts
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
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
import uniffi.autoyou_connect_ffi.installAndroidCredentials
import java.io.File

class ConnectWebViewActivity : ComponentActivity() {
    private var engine: AppEngine? = null
    private lateinit var webView: WebView
    private var dashboard: Uri? = null
    private var pending: PermissionRequest? = null
    private val permissions = mapOf(
        PermissionRequest.RESOURCE_AUDIO_CAPTURE to Manifest.permission.RECORD_AUDIO,
        PermissionRequest.RESOURCE_VIDEO_CAPTURE to Manifest.permission.CAMERA,
    )
    private fun isDashboard(uri: Uri): Boolean {
        val trusted = dashboard ?: return false
        return uri.scheme == trusted.scheme && uri.host == trusted.host && uri.port == trusted.port
    }
    private val prompt = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { grants ->
        val request = pending ?: return@registerForActivityResult
        pending = null
        if (isDashboard(request.origin) && request.resources.all { grants[permissions.getValue(it)] == true }) {
            request.grant(request.resources)
        } else request.deny()
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        installAndroidCredentials(KeystoreCredentials(applicationContext))
        webView = WebView(this).apply {
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest) =
                    !isDashboard(request.url)
            }
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.mediaPlaybackRequiresUserGesture = false
            webChromeClient = object : WebChromeClient() {
                override fun onPermissionRequest(request: PermissionRequest) {
                    if (pending != null || !isDashboard(request.origin) ||
                        request.resources.isEmpty() || !request.resources.all { it in permissions }) {
                        request.deny()
                        return
                    }
                    pending = request
                    prompt.launch(request.resources.map { permissions.getValue(it) }.toTypedArray())
                }
                override fun onPermissionRequestCanceled(request: PermissionRequest) {
                    if (pending === request) pending = null
                }
            }
        }
        setContentView(webView)

        lifecycleScope.launch {
            val stateDir = File(filesDir, "me.autoyou.connect").apply { mkdirs() }
            val started = withContext(NonCancellable) {
                startApp(stateDir = stateDir.absolutePath, network = "public")
            }
            if (isDestroyed) {
                withContext(NonCancellable) { started.shutdown() }
                return@launch
            }
            engine = started
            if (!isExportedShell()) started.setRole("client")
            val url = started.startLocalUi()
            dashboard = Uri.parse(url)
            val incoming = intent?.data?.toString()?.takeIf {
                it.length <= 131072 && (it.startsWith("autoyou-connect://") || it.startsWith("ay://"))
            }
            webView.loadUrl(if (incoming == null) url else url + "&join=" + Uri.encode(incoming))
        }
    }

    private fun isExportedShell(): Boolean =
        packageManager.getActivityInfo(componentName, 0).exported

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        forwardDeepLink(intent)
    }

    private fun forwardDeepLink(intent: Intent?) {
        val link = intent?.data?.toString() ?: return
        if (link.length > 131072 || !(link.startsWith("autoyou-connect://") || link.startsWith("ay://"))) return
        val safeArg = JSONArray().put(link).toString()
        webView.post {
            webView.evaluateJavascript("window.__aycOpenLink && window.__aycOpenLink($safeArg[0]);", null)
        }
    }

    override fun onDestroy() {
        val current = engine
        engine = null
        pending?.deny()
        pending = null
        dashboard = null
        webView.destroy()
        if (current != null) {
            CoroutineScope(Dispatchers.IO).launch { current.shutdown() }
        }
        super.onDestroy()
    }
}
