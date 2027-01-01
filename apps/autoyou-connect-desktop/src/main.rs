// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! AutoYou Connect for Windows, macOS and Linux.
//!
//! A tray (menu bar) app around the shared engine and UI: one process that
//! hosts, joins, or does both at the same time; connects to full AutoYou-Server
//! over SCTP DataChannels; transfers files and media bidirectionally; keeps
//! connections alive with the window closed; opens `autoyou-connect://connect`
//! links; notifies about messages, transfers and calls; and integrates cleanly
//! with macOS overlay traffic lights, native menus, and Finder drag-and-drop.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod remote;

use autoyou_connect_app::{
    ApiError, Engine, Platform,
    api::dispatch,
    dashboard::{self, Dashboard},
};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(target_os = "macos")]
use tauri::menu::Submenu;
use tauri::menu::{CheckMenuItem, IconMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, DragDropEvent, Emitter, Manager, State, WindowEvent};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt as _};
use tauri_plugin_deep_link::DeepLinkExt;
use tauri_plugin_notification::NotificationExt;
#[cfg(not(target_os = "linux"))]
use tauri_plugin_opener::OpenerExt;

struct Shared {
    engine: Arc<Engine>,
    remote: Arc<remote::Remote>,
    pending_link: Mutex<Option<String>>,
    ui_ready: AtomicBool,
    dashboard: tokio::sync::Mutex<Option<Dashboard>>,
}

/// True inside the Mac App Store build, which macOS runs in the App Sandbox.
/// The Store build keeps the same engine and UI but leaves out what a sandboxed
/// app may not do: login items written to ~/Library/LaunchAgents and the
/// single-instance socket in /tmp. macOS already keeps one instance per app.
fn app_store_build() -> bool {
    cfg!(target_os = "macos") && std::env::var_os("APP_SANDBOX_CONTAINER_ID").is_some()
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

const BROWSER_FAILED: &str = "Could not open your browser. Open it yourself, then try again.";
const FOLDER_FAILED: &str = "Could not show the file. Look for it in your file manager.";
const AUTOSTART_FAILED: &str = "Could not change whether AutoYou Connect starts when you sign in. Try again.";

/// Give the person a plain sentence and keep the technical error in the log.
fn plain_error(message: &str, error: impl std::fmt::Display) -> String {
    tracing::warn!(%error, "{message}");
    message.to_string()
}

async fn ensure_dashboard(state: &Shared) -> Result<Dashboard, String> {
    let mut current = state.dashboard.lock().await;
    if let Some(existing) = current.as_ref() {
        return Ok(existing.clone());
    }
    let addr = "127.0.0.1:0".parse().map_err(|_| "AutoYou Connect could not open its page. Restart the app.".to_string())?;
    let served = dashboard::serve(state.engine.clone(), addr).await.map_err(|e| e.message)?;
    *current = Some(served.clone());
    Ok(served)
}

#[tauri::command]
async fn api(state: State<'_, Shared>, command: String, body: Option<Value>) -> Result<Value, ApiError> {
    dispatch(&state.engine, &command, &body.unwrap_or_else(|| json!({}))).await
}

#[tauri::command]
async fn platform(app: AppHandle, state: State<'_, Shared>) -> Result<Value, String> {
    let dash = ensure_dashboard(&state).await.ok();
    Ok(json!({
        "desktop": true,
        "os": std::env::consts::OS,
        "version": app.package_info().version.to_string(),
        "autostart": if app_store_build() { Value::Null } else { json!(app.autolaunch().is_enabled().unwrap_or(false)) },
        "store": app_store_build(),
        "media_base": dash.as_ref().map(|d| d.base_url.clone()),
        "media_token": dash.as_ref().map(|d| d.token.clone()),
    }))
}

fn open_browser_url(app: &AppHandle, url: &str) -> Result<(), String> {
    if url.starts_with("http://") {
        #[cfg(target_os = "macos")]
        if app_store_build() {
            let page = autoyou_connect_app::profile::browser_page(&app.state::<Shared>().engine.state_dir, url)
                .map_err(|e| e.to_string())?;
            return app.opener().open_path(page.to_string_lossy(), None::<&str>).map_err(|e| plain_error(BROWSER_FAILED, e));
        }
        return autoyou_connect_app::profile::open_private_page(&app.state::<Shared>().engine.state_dir, url)
            .map_err(|e| e.to_string());
    }
    #[cfg(target_os = "linux")]
    {
        let _ = app;
        autoyou_connect_app::linux::open_url(url).map_err(|e| plain_error(BROWSER_FAILED, e))
    }
    #[cfg(not(target_os = "linux"))]
    {
        #[cfg(target_os = "macos")]
        {
            if !app_store_build() {
                // `tauri-plugin-opener` passes `--` to `/usr/bin/open`, which exits 1 on macOS.
                match std::process::Command::new("/usr/bin/open").arg(url).status() {
                    Ok(status) if status.success() => return Ok(()),
                    Ok(status) => {
                        tracing::warn!(%status, "direct /usr/bin/open failed; falling back to opener");
                    }
                    Err(err) => {
                        tracing::warn!(%err, "failed to run /usr/bin/open; falling back to opener");
                    }
                }
            }
        }
        app.opener().open_url(url, None::<&str>).map_err(|e| plain_error(BROWSER_FAILED, e))
    }
}

/// Open a loopback URL (a shared app or SCTP web proxy forwarded to this computer)
/// in the default browser. Other URLs are refused.
#[tauri::command]
fn open_url(app: AppHandle, url: String) -> Result<(), String> {
    let parsed = tauri::Url::parse(&url).ok();
    let allowed = parsed.as_ref().is_some_and(|u| {
        let local = u.scheme() == "http"
            && u.username().is_empty()
            && u.password().is_none()
            && u.port().is_some()
            && u.host_str().is_some_and(|h| matches!(h, "127.0.0.1" | "localhost" | "[::1]") || h.ends_with(".localhost"));
        let cloud_auth = u.scheme() == "https"
            && u.username().is_empty()
            && u.password().is_none()
            && u.host_str() == Some("app.autoyou.me")
            && u.port().is_none()
            && u.path().starts_with("/v1/auth/");
        local || cloud_auth
    });
    if !allowed {
        return Err("AutoYou Connect can only open pages on this computer and the AutoYou Cloud sign-in page.".into());
    }
    open_browser_url(&app, parsed.as_ref().map(tauri::Url::as_str).unwrap_or(&url))
}

/// Reveal a completed transfer file in Finder (macOS), Explorer (Windows), or the file manager (Linux).
#[tauri::command]
fn reveal_file(app: AppHandle, state: State<'_, Shared>, id: String) -> Result<(), String> {
    let item = state.engine.transfers.get(&id).ok_or_else(|| "This file is no longer in the list.".to_string())?;
    let path = item
        .local_path
        .filter(|p| p.is_file())
        .ok_or_else(|| "This file is not on this computer. It may still be arriving, or it was moved or deleted.".to_string())?;
    #[cfg(any(target_os = "macos", windows))]
    {
        // Uses NSWorkspace on macOS (App Sandbox safe) and SHOpenFolderAndSelectItems on Windows
        // (avoids `explorer /select,<path>` comma-splitting issues).
        app.opener().reveal_item_in_dir(&path).map_err(|e| plain_error(FOLDER_FAILED, e))?;
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    let _ = &app;
    #[cfg(target_os = "linux")]
    autoyou_connect_app::linux::reveal_file(&path).map_err(|e| plain_error(FOLDER_FAILED, e))?;
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        if let Some(parent) = path.parent() {
            std::process::Command::new("xdg-open").arg(parent).spawn().map_err(|e| plain_error(FOLDER_FAILED, e))?;
        }
    }
    Ok(())
}

#[tauri::command]
fn set_autostart(app: AppHandle, enabled: bool) -> Result<bool, String> {
    if app_store_build() {
        return Err("Starting when you sign in is not available in the Mac App Store version.".into());
    }
    let launcher = app.autolaunch();
    if enabled { launcher.enable() } else { launcher.disable() }.map_err(|e| plain_error(AUTOSTART_FAILED, e))?;
    let on = launcher.is_enabled().unwrap_or(enabled);
    if let Some(item) = app.try_state::<TrayItems>()
        && let Some(autostart) = &item.autostart
    {
        let _ = autostart.set_checked(on);
    }
    Ok(on)
}

#[tauri::command]
fn restart(app: AppHandle) {
    app.restart();
}

/// The UI asks for a link that arrived before it was ready.
#[tauri::command]
fn take_pending_link(app: AppHandle, state: State<'_, Shared>) -> Option<String> {
    let was_ready = state.ui_ready.swap(true, Ordering::AcqRel);
    if !was_ready && desktop_smoke_requested() {
        finish_desktop_smoke(&app);
    }
    lock(&state.pending_link).take()
}

fn desktop_smoke_requested() -> bool {
    std::env::var("AUTOYOU_CONNECT_DESKTOP_SMOKE").is_ok_and(|value| value == "1")
}

fn finish_desktop_smoke(app: &AppHandle) {
    // This opt-in path is used by the native release jobs. Reaching this
    // command proves that the shipped UI loaded and initialized over IPC.
    let Some(root) = std::env::var_os("AUTOYOU_TEST_ROOT").filter(|root| !root.is_empty()) else {
        app.exit(2);
        return;
    };
    let report = json!({
        "result": "passed", "ui_ready": true, "os": std::env::consts::OS,
        "version": app.package_info().version.to_string(),
        "main_window": app.get_webview_window("main").is_some(),
        "scope": "Native window, bundled UI and engine IPC startup; no capture or input permission is granted",
    });
    let path = std::path::PathBuf::from(root).join("desktop-smoke.json");
    if let Err(error) = autoyou_connect::auth::store::write_atomic(&path, report.to_string().as_bytes()) {
        tracing::error!(%error, "Could not write the isolated desktop smoke report");
        app.exit(1);
        return;
    }
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        handle.exit(0);
    });
}

/// Linux and macOS: WKWebView / WebKitGTK custom schemes lack `navigator.mediaDevices`,
/// so voice/video runs in the user's browser on `http://localhost:<port>` through the dashboard.
#[tauri::command]
async fn open_call_in_browser(
    app: AppHandle,
    state: State<'_, Shared>,
    session: u64,
    video: bool,
    answer: bool,
    call_id: Option<String>,
) -> Result<String, String> {
    let answer_id = if answer {
        let id = call_id
            .filter(|id| state.engine.can_answer_call(session, id))
            .ok_or_else(|| "That call has ended. Answer the current call instead.".to_string())?;
        Some(id)
    } else {
        None
    };
    let served = ensure_dashboard(&state).await?;
    let base = served.url.replacen("http://127.0.0.1:", "http://localhost:", 1);
    let url = if let Some(id) = answer_id {
        if !state.engine.can_answer_call(session, &id) {
            return Err("That call has ended. Answer the current call instead.".into());
        }
        let mut parameters = tauri::Url::parse("http://localhost/").map_err(|_| BROWSER_FAILED.to_string())?;
        parameters.query_pairs_mut().append_pair("answer", &session.to_string()).append_pair("call_id", &id);
        format!("{base}&{}", parameters.query().unwrap_or_default())
    } else {
        format!("{base}&call={session}{}", if video { "&video=1" } else { "" })
    };
    open_browser_url(&app, &url)?;
    Ok(url)
}

struct TrayItems {
    status: MenuItem<tauri::Wry>,
    autostart: Option<CheckMenuItem<tauri::Wry>>,
}

fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn window_active(app: &AppHandle) -> bool {
    app.get_webview_window("main")
        .map(|w| w.is_visible().unwrap_or(false) && w.is_focused().unwrap_or(false) && !w.is_minimized().unwrap_or(false))
        .unwrap_or(false)
}

fn emit(app: &AppHandle, value: Value) {
    let _ = app.emit("connect", value);
}

/// An `autoyou-connect://` link was opened: offer to join (never join silently).
fn handle_url(app: &AppHandle, url: &str) {
    let lower = url.trim().to_ascii_lowercase();
    let ay = ["ay://p#", "ay://a#", "ay://l#", "ay://c#"].iter().any(|prefix| lower.starts_with(*prefix));
    if !ay && !lower.starts_with("autoyou-connect://") {
        return;
    }
    show_window(app);
    if ay || lower.starts_with("autoyou-connect://connect") || lower.starts_with("autoyou-connect://pap") {
        let state = app.state::<Shared>();
        if state.ui_ready.load(Ordering::Acquire) {
            emit(app, json!({"type": "link", "link": url.trim()}));
        } else {
            *lock(&state.pending_link) = Some(url.trim().to_string());
        }
    } else {
        emit(app, json!({"type": "toast", "message": "That link is for the AutoYou app, not AutoYou Connect."}));
    }
}

/// Register `autoyou-connect://` on Windows and Linux only when no other app
/// handles it, and never from tests.
fn register_scheme(app: &AppHandle) {
    if std::env::var_os("AUTOYOU_TEST_ROOT").is_some() || std::env::var_os("AUTOYOU_CONNECT_NO_REGISTER").is_some() {
        return;
    }
    #[cfg(any(windows, target_os = "linux"))]
    {
        if app.deep_link().is_registered("autoyou-connect").unwrap_or(false) {
            return;
        }
        if other_handler_exists() {
            tracing::info!("another app handles autoyou-connect:// links; not registering");
            return;
        }
        if let Err(error) = app.deep_link().register("autoyou-connect") {
            tracing::warn!(%error, "could not register autoyou-connect:// links");
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    let _ = app;
}

#[cfg(windows)]
fn other_handler_exists() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new("reg")
        .args(["query", r"HKCR\autoyou-connect\shell\open\command"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn other_handler_exists() -> bool {
    std::process::Command::new("xdg-mime")
        .args(["query", "default", "x-scheme-handler/autoyou-connect"])
        .output()
        .map(|output| !String::from_utf8_lossy(&output.stdout).trim().is_empty())
        .unwrap_or(false)
}

fn refresh_tray_status(app: &AppHandle, engine: &Engine, previous: &mut String) {
    let state = engine.state();
    let visitors = state["visitors"].as_array().map(Vec::len).unwrap_or(0);
    let online = state["spaces"].as_array().map(|s| s.iter().filter(|x| x["status"] == "online").count()).unwrap_or(0);
    let transfers = state["active_transfers"].as_array().map(Vec::len).unwrap_or(0);
    let text = match (visitors, online, transfers) {
        (0, 0, 0) => "Ready · Nothing connected".to_string(),
        (v, o, t) => {
            let mut parts = Vec::new();
            if o > 0 {
                parts.push(format!("You joined {o}"));
            }
            if v > 0 {
                parts.push(format!("{v} connected to you"));
            }
            if t > 0 {
                parts.push(format!("{t} active transfer{}", if t == 1 { "" } else { "s" }));
            }
            parts.join(" · ")
        }
    };
    if text == *previous {
        return;
    }
    *previous = text.clone();
    if let Some(items) = app.try_state::<TrayItems>() {
        let _ = items.status.set_text(&text);
    }
    if let Some(tray) = app.tray_by_id("main") {
        let _ = tray.set_tooltip(Some(format!("AutoYou Connect — {text}")));
    }
}

/// Forward engine events to the UI, notify when the window is not in use,
/// and keep the tray status current reactively (zero idle CPU polling).
fn spawn_bridge(app: AppHandle, engine: Arc<Engine>) {
    let mut events = engine.events.subscribe();
    let tray_wakeup = Arc::new(tokio::sync::Notify::new());
    let tray_signal = tray_wakeup.clone();
    let bridge = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            match events.recv().await {
                Ok(event) => {
                    let kind = event["type"].as_str().unwrap_or_default();
                    if matches!(kind, "state" | "session" | "closed" | "transfer") {
                        tray_signal.notify_one();
                    }
                    emit(&bridge, event.clone());
                    notify(&bridge, &event);
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    tray_signal.notify_one();
                    emit(&bridge, json!({"type": "state"}));
                }
                Err(_) => return,
            }
        }
    });
    tauri::async_runtime::spawn(async move {
        let mut last = String::new();
        refresh_tray_status(&app, &engine, &mut last);
        loop {
            let _ = tokio::time::timeout(Duration::from_secs(60), tray_wakeup.notified()).await;
            // Coalesce bursty transfer/session updates without spinning.
            tokio::time::sleep(Duration::from_millis(350)).await;
            refresh_tray_status(&app, &engine, &mut last);
        }
    });
}

fn notify(app: &AppHandle, event: &Value) {
    if window_active(app) {
        return;
    }
    let (title, body) = match event["type"].as_str() {
        Some("chat") if event["message"]["mine"] != true => {
            if let Some(att) = event["message"].get("attachment") {
                let fname = att["filename"].as_str().unwrap_or("a file");
                let who = event["message"]["from_name"].as_str().unwrap_or("another device");
                (format!("File from {who}"), format!("Received {fname}"))
            } else {
                let text: String = event["message"]["text"].as_str().unwrap_or_default().chars().take(140).collect();
                (event["message"]["from_name"].as_str().unwrap_or("New message").to_string(), text)
            }
        }
        Some("call") if event["event"]["event"] == "call_state" && event["event"]["state"] == "invite" => {
            let who = event["name"].as_str().unwrap_or("Someone");
            let kind = if event["event"]["video"] == true { "video" } else { "voice" };
            (format!("{who} is calling"), format!("Incoming {kind} call. Open AutoYou Connect to answer."))
        }
        _ => return,
    };
    let _ = app.notification().builder().title(title).body(body).show();
}

// Use the same artwork in the system menu and in the app. The menu
// glyphs are small PNG renders of i-link and i-join from ui/icons.svg.
fn menu_icon(bytes: &'static [u8]) -> tauri::Result<Option<tauri::image::Image<'static>>> {
    tauri::image::Image::from_bytes(bytes).map(Some)
}

#[cfg(target_os = "macos")]
fn build_macos_menu(app: &AppHandle) -> tauri::Result<()> {
    let about = PredefinedMenuItem::about(app, Some("About AutoYou Connect"), None)?;
    let settings = MenuItem::with_id(app, "menu-settings", "Settings…", true, Some("CmdOrCtrl+,"))?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let services = PredefinedMenuItem::services(app, None)?;
    let hide = PredefinedMenuItem::hide(app, None)?;
    let hide_others = PredefinedMenuItem::hide_others(app, None)?;
    let show_all = PredefinedMenuItem::show_all(app, None)?;
    let sep3 = PredefinedMenuItem::separator(app)?;
    let quit = PredefinedMenuItem::quit(app, Some("Quit AutoYou Connect"))?;
    let app_sub = Submenu::with_items(
        app,
        "AutoYou Connect",
        true,
        &[&about, &sep1, &settings, &sep2, &services, &hide, &hide_others, &show_all, &sep3, &quit],
    )?;

    let invite = IconMenuItem::with_id(
        app,
        "menu-invite",
        "Invite someone…",
        true,
        menu_icon(include_bytes!("../icons/menu-invite.png"))?,
        Some("CmdOrCtrl+I"),
    )?;
    let join = IconMenuItem::with_id(
        app,
        "menu-join",
        "Join a device or server…",
        true,
        menu_icon(include_bytes!("../icons/menu-join.png"))?,
        Some("CmdOrCtrl+J"),
    )?;
    let palette = MenuItem::with_id(app, "menu-palette", "Search…", true, Some("CmdOrCtrl+K"))?;
    let sep_f = PredefinedMenuItem::separator(app)?;
    let close_win = MenuItem::with_id(app, "menu-hide-window", "Close to menu bar", true, Some("CmdOrCtrl+W"))?;
    let file_sub = Submenu::with_items(app, "Connections", true, &[&invite, &join, &palette, &sep_f, &close_win])?;

    let undo = PredefinedMenuItem::undo(app, None)?;
    let redo = PredefinedMenuItem::redo(app, None)?;
    let sep_e1 = PredefinedMenuItem::separator(app)?;
    let cut = PredefinedMenuItem::cut(app, None)?;
    let copy = PredefinedMenuItem::copy(app, None)?;
    let paste = PredefinedMenuItem::paste(app, None)?;
    let select_all = PredefinedMenuItem::select_all(app, None)?;
    let edit_sub = Submenu::with_items(app, "Edit", true, &[&undo, &redo, &sep_e1, &cut, &copy, &paste, &select_all])?;

    let minimize = PredefinedMenuItem::minimize(app, None)?;
    let maximize = PredefinedMenuItem::maximize(app, None)?;
    let sep_w = PredefinedMenuItem::separator(app)?;
    let show_main = IconMenuItem::with_id(
        app,
        "menu-open",
        "AutoYou Connect",
        true,
        menu_icon(include_bytes!("../icons/32x32.png"))?,
        Some("CmdOrCtrl+0"),
    )?;
    let win_sub = Submenu::with_items(app, "Window", true, &[&minimize, &maximize, &sep_w, &show_main])?;

    let menu = Menu::with_items(app, &[&app_sub, &file_sub, &edit_sub, &win_sub])?;
    app.set_menu(menu)?;
    app.on_menu_event(|app, event| match event.id().as_ref() {
        "menu-open" => show_window(app),
        "menu-hide-window" => {
            if let Some(state) = app.try_state::<Shared>() {
                state.remote.stop();
            }
            if let Some(w) = app.get_webview_window("main") {
                // Keep a recovery path if installation of the menu bar icon failed.
                if !tray_available(app) || w.hide().is_err() {
                    let _ = w.minimize();
                }
            }
        }
        "menu-settings" => {
            show_window(app);
            emit(app, json!({"type": "navigate", "path": "/settings"}));
        }
        "menu-invite" => {
            show_window(app);
            emit(app, json!({"type": "invite"}));
        }
        "menu-join" => {
            show_window(app);
            emit(app, json!({"type": "link", "link": ""}));
        }
        "menu-palette" => {
            show_window(app);
            emit(app, json!({"type": "palette"}));
        }
        _ => {}
    });
    Ok(())
}

fn tray_host_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        use dbus::blocking::Connection;
        Connection::new_session()
            .and_then(|connection| {
                let (available,): (bool,) = connection
                    .with_proxy("org.freedesktop.DBus", "/org/freedesktop/DBus", Duration::from_millis(500))
                    .method_call("org.freedesktop.DBus", "NameHasOwner", ("org.kde.StatusNotifierWatcher",))?;
                Ok(available)
            })
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    true
}

fn tray_available(app: &AppHandle) -> bool {
    app.tray_by_id("main").is_some() && tray_host_available()
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    if !tray_host_available() {
        tracing::info!("No desktop tray host; using the main window");
        return Ok(());
    }
    let open = IconMenuItem::with_id(
        app,
        "open",
        "Open AutoYou Connect",
        true,
        menu_icon(include_bytes!("../icons/32x32.png"))?,
        None::<&str>,
    )?;
    let invite = IconMenuItem::with_id(
        app,
        "invite",
        "Invite someone…",
        true,
        menu_icon(include_bytes!("../icons/menu-invite.png"))?,
        None::<&str>,
    )?;
    let join = IconMenuItem::with_id(
        app,
        "join",
        "Join a device or server…",
        true,
        menu_icon(include_bytes!("../icons/menu-join.png"))?,
        None::<&str>,
    )?;
    let status = MenuItem::with_id(app, "status", "Starting…", false, None::<&str>)?;
    let autostart = if app_store_build() {
        None
    } else {
        let autostart_on = app.autolaunch().is_enabled().unwrap_or(false);
        Some(CheckMenuItem::with_id(app, "autostart", "Start when I sign in", true, autostart_on, None::<&str>)?)
    };
    let stop = MenuItem::with_id(app, "stop-sharing", "Stop sharing", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit AutoYou Connect", true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let separator2 = PredefinedMenuItem::separator(app)?;
    let separator3 = PredefinedMenuItem::separator(app)?;
    let menu = match &autostart {
        Some(autostart) => Menu::with_items(
            app,
            &[&open, &invite, &join, &stop, &separator, &status, &separator2, autostart, &separator3, &quit],
        )?,
        None => Menu::with_items(app, &[&open, &invite, &join, &stop, &separator, &status, &separator2, &quit])?,
    };
    #[cfg(target_os = "macos")]
    let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/128x128.png"))?;
    #[cfg(not(target_os = "macos"))]
    let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/32x32.png"))?;
    TrayIconBuilder::with_id("main")
        .icon(icon)
        .tooltip("AutoYou Connect")
        .menu(&menu)
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_window(app),
            "stop-sharing" => {
                if let Some(state) = app.try_state::<Shared>() {
                    let engine = state.engine.clone();
                    tauri::async_runtime::spawn(async move {
                        if let Err(error) = engine.set_role("client") {
                            tracing::error!(message=%error.message,"Failed to stop sharing");
                        }
                    });
                }
            }
            "invite" => {
                show_window(app);
                emit(app, json!({"type": "invite"}));
            }
            "join" => {
                show_window(app);
                emit(app, json!({"type": "link", "link": ""}));
            }
            "autostart" if !app_store_build() => {
                let enabled = !app.autolaunch().is_enabled().unwrap_or(false);
                let _ = set_autostart(app.clone(), enabled);
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if !cfg!(target_os = "macos")
                && let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event
            {
                show_window(tray.app_handle());
            }
        })
        .build(app)?;
    app.manage(TrayItems { status, autostart });
    Ok(())
}

#[cfg(target_os = "linux")]
fn prepare_wsl_webview() -> std::io::Result<()> {
    use std::os::unix::process::CommandExt;
    if !autoyou_connect_app::linux::is_wsl() {
        return Ok(());
    }
    // WSLg's XWayland path works without a GPU-backed DMA-BUF renderer.
    // Preserve explicit operator choices. Re-exec before GTK or any runtime
    // threads start; mutating the process environment is unsafe in Rust 2024.
    let defaults = [("GDK_BACKEND", "x11"), ("WEBKIT_DISABLE_DMABUF_RENDERER", "1")];
    let missing: Vec<_> = defaults.into_iter().filter(|(key, _)| std::env::var_os(key).is_none()).collect();
    if missing.is_empty() {
        return Ok(());
    }
    let mut command = std::process::Command::new(std::env::current_exe()?);
    command.args(std::env::args_os().skip(1)).envs(missing);
    Err(command.exec())
}

fn main() {
    #[cfg(target_os = "linux")]
    if let Err(error) = prepare_wsl_webview() {
        eprintln!("AutoYou Connect could not prepare its WSL window: {error}");
        std::process::exit(1);
    }
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("AUTOYOU_CONNECT_LOG").unwrap_or_else(|_| "warn".into()))
        .with_writer(std::io::stderr)
        .init();
    let start_hidden = std::env::args().any(|arg| arg == "--hidden");
    let test_root = std::env::var_os("AUTOYOU_TEST_ROOT").filter(|root| !root.is_empty());
    if desktop_smoke_requested() && test_root.is_none() {
        eprintln!("Desktop smoke tests require AUTOYOU_TEST_ROOT; no normal profile was opened.");
        std::process::exit(2);
    }
    let mut context = tauri::generate_context!();
    // The configuration ignores an absolute WebView folder, so tests create the window themselves.
    let test_windows = test_root.as_ref().map(|root| {
        let windows = context.config().app.windows.clone();
        for window in &mut context.config_mut().app.windows {
            window.create = false;
        }
        (windows, std::path::PathBuf::from(root).join("connect-webview"))
    });
    let builder = if app_store_build() || test_root.is_some() {
        tauri::Builder::default()
    } else {
        tauri::Builder::default().plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| show_window(app)))
    };
    let app = builder
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_autostart::init(MacosLauncher::LaunchAgent, Some(vec!["--hidden"])))
        .invoke_handler(tauri::generate_handler![
            api,
            remote::desktop_action,
            remote::desktop_frame,
            platform,
            open_url,
            reveal_file,
            set_autostart,
            restart,
            take_pending_link,
            open_call_in_browser
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            if let Some((windows, folder)) = &test_windows {
                for window in windows {
                    tauri::WebviewWindowBuilder::from_config(&handle, window)?.data_directory(folder.clone()).build()?;
                }
            }
            // Set a larger runtime icon for Alt-Tab and high-DPI taskbars.
            // The Mac Dock uses CFBundleIconFile from the application bundle.
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            if let Some(window) = app.get_webview_window("main")
                && let Err(error) = window.set_icon(tauri::image::Image::from_bytes(include_bytes!("../icons/128x128.png"))?)
            {
                tracing::warn!(%error, "Using the default window icon");
            }
            let platform = Platform {
                shell: "desktop",
                calls_in_browser: cfg!(any(target_os = "linux", target_os = "macos")),
                os: std::env::consts::OS,
            };
            let engine = tauri::async_runtime::block_on(autoyou_connect_app::start(None, None, platform, true))
                .map_err(|error| -> Box<dyn std::error::Error> { format!("AutoYou Connect could not start: {error}").into() })?;
            let initial_dash = tauri::async_runtime::block_on(async {
                if let Ok(addr) = "127.0.0.1:0".parse() { dashboard::serve(engine.clone(), addr).await.ok() } else { None }
            });
            app.manage(Shared {
                remote: remote::Remote::install(&engine),
                engine: engine.clone(),
                pending_link: Mutex::new(None),
                ui_ready: AtomicBool::new(false),
                dashboard: tokio::sync::Mutex::new(initial_dash),
            });
            #[cfg(target_os = "macos")]
            build_macos_menu(&handle)?;
            if let Err(error) = build_tray(&handle) {
                tracing::warn!(%error, "Could not create the desktop tray; using the main window");
            }
            spawn_bridge(handle.clone(), engine);
            register_scheme(&handle);
            let links = handle.clone();
            app.deep_link().on_open_url(move |event| {
                for url in event.urls() {
                    handle_url(&links, url.as_str());
                }
            });
            if let Ok(Some(urls)) = app.deep_link().get_current() {
                for url in urls {
                    handle_url(&handle, url.as_str());
                }
            }
            if !start_hidden || !tray_available(&handle) {
                show_window(&handle);
            }
            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } if window.label() == "main" => {
                if let Some(state) = window.try_state::<Shared>() {
                    state.remote.stop();
                }
                if tray_available(window.app_handle()) && window.hide().is_ok() {
                    api.prevent_close();
                }
            }
            WindowEvent::DragDrop(drop_event) if window.label() == "main" => match drop_event {
                DragDropEvent::Enter { paths, .. } => {
                    let list: Vec<String> = paths.iter().filter(|p| p.is_file()).map(|p| p.display().to_string()).collect();
                    emit(window.app_handle(), json!({"type": "file-drop", "state": "enter", "paths": list}));
                }
                DragDropEvent::Drop { paths, .. } => {
                    let list: Vec<String> = paths.iter().filter(|p| p.is_file()).map(|p| p.display().to_string()).collect();
                    emit(window.app_handle(), json!({"type": "file-drop", "state": "drop", "paths": list}));
                }
                DragDropEvent::Leave => {
                    emit(window.app_handle(), json!({"type": "file-drop", "state": "leave", "paths": []}));
                }
                _ => {}
            },
            _ => {}
        })
        .build(context);
    match app {
        Ok(app) => app.run(|app, event| {
            if matches!(event, tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit)
                && let Some(state) = app.try_state::<Shared>()
            {
                state.remote.stop();
            }
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = event {
                show_window(app);
            }
            let _ = (app, event);
        }),
        Err(error) => {
            eprintln!("AutoYou Connect could not start: {error}");
            std::process::exit(1);
        }
    }
}
