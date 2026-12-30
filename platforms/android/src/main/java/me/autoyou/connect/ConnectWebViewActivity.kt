// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Drop-in Android Activity hosting the unified AutoYou Connect Rust engine
// (`build-android.sh` -> `uniffi.autoyou_connect_ffi`) inside a loopback-bound
// WebView with WebRTC voice/video, bidirectional file transfers, spaces, and
// `autoyou-connect://connect` intent handling.

package me.autoyou.connect

import android.annotation.SuppressLint
import android.app.Dialog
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
import android.widget.Button
import android.widget.LinearLayout
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.CancellationException
import org.json.JSONArray
import org.json.JSONObject
import uniffi.autoyou_connect_ffi.AppEngine
import uniffi.autoyou_connect_ffi.startApp
import uniffi.autoyou_connect_ffi.installAndroidCredentials
import java.io.File

class ConnectWebViewActivity : ComponentActivity() {
    private var engine: AppEngine? = null
    private lateinit var webView: WebView
    private var dashboard: Uri? = null
    private var sharedApp: Dialog? = null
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
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                    if (isDashboard(request.url)) return false
                    if (request.isForMainFrame && view.url?.let { isDashboard(Uri.parse(it)) } == true) {
                        reviewForward(request.url)
                    }
                    return true
                }
            }
            settings.javaScriptEnabled = true
            // Apps opens a window after the local forward has been established.
            // Route it through the main-frame check without replacing the dashboard.
            settings.javaScriptCanOpenWindowsAutomatically = true
            settings.setSupportMultipleWindows(false)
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
            if (!isExportedShell()) {
                // An embedded client has already completed the enclosing app's setup.
                // Keep the invitation review in front and leave hosting disabled.
                started.setRole("client")
                started.call("onboard", "{}")
            }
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

    private fun reviewForward(target: Uri) {
        val current = engine ?: return
        if (sharedApp != null || target.scheme != "http" || target.host != "127.0.0.1" ||
            target.userInfo != null || target.port !in 1..65535 || target.port == dashboard?.port) return
        lifecycleScope.launch {
            val allowed = try {
                val forwards = JSONObject(current.call("state", "{}")).getJSONArray("forwards")
                (0 until forwards.length()).any { forwards.getJSONObject(it).optString("url") == target.toString() }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                false
            }
            if (engine !== current || sharedApp != null || isFinishing || isDestroyed) return@launch
            if (allowed) showForward(target)
            else Toast.makeText(this@ConnectWebViewActivity, "This app is no longer shared.", Toast.LENGTH_SHORT).show()
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun showForward(target: Uri) {
        val dialog = Dialog(this, android.R.style.Theme_DeviceDefault_NoActionBar)
        val page = WebView(this).apply {
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                    val next = request.url
                    return next.scheme != target.scheme || next.encodedAuthority != target.encodedAuthority
                }
            }
        }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            ViewCompat.setOnApplyWindowInsetsListener(this) { view, insets ->
                val safe = insets.getInsets(WindowInsetsCompat.Type.systemBars() or
                    WindowInsetsCompat.Type.displayCutout() or WindowInsetsCompat.Type.ime())
                view.setPadding(safe.left, safe.top, safe.right, safe.bottom)
                insets
            }
            addView(Button(context).apply {
                text = "Back to Connect"
                setOnClickListener { dialog.dismiss() }
            })
            addView(page, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        }
        dialog.setContentView(content)
        dialog.setOnDismissListener {
            content.removeView(page)
            page.destroy()
            sharedApp = null
        }
        sharedApp = dialog
        dialog.show()
        page.loadUrl(target.toString())
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (dashboard == null) {
            // The initial page will receive this invitation when the engine is ready.
            setIntent(intent)
            return
        }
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
        sharedApp?.dismiss()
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
