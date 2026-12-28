// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Drop-in SwiftUI + WKWebView shell for iOS 15+ (and embedded macOS) powered
// by the Rust `AutoYouConnect` UniFFI package (`build-xcframework.sh`).
// Renders the unified Connect UI over the authenticated 127.0.0.1 loopback
// session, supports inline WebRTC voice/video calls, HTTP 206 media playback,
// bidirectional file transfers, AutoYou-Server SCTP connections, and
// `autoyou-connect://connect` deep links.

import SwiftUI
import WebKit
import AutoYouConnect

@MainActor
public final class ConnectHostModel: ObservableObject {
    @Published public private(set) var uiURL: URL?
    @Published public private(set) var startupError: String?
    private var engine: AppEngine?

    public init() {}

    public func start(network: String = "public") async {
        guard engine == nil else { return }
        do {
            let support = try FileManager.default
                .url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
                .appendingPathComponent("me.autoyou.connect", isDirectory: true)
            try FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
            let started = try await startApp(stateDir: support.path, network: network)
            let localURL = try await started.startLocalUi()
            self.engine = started
            self.uiURL = URL(string: localURL)
        } catch {
            NSLog("AutoYou Connect could not start: %@", String(describing: error))
            self.startupError = "AutoYou Connect could not start. Close the app, then open it again."
        }
    }

    public func handleIncomingURL(_ url: URL) {
        guard url.scheme?.lowercased() == "autoyou-connect" else { return }
        // Never join silently: emit a preview/join prompt in the UI.
        NotificationCenter.default.post(name: .autoYouConnectDeepLink, object: url.absoluteString)
    }
}

extension Notification.Name {
    public static let autoYouConnectDeepLink = Notification.Name("AutoYouConnectDeepLink")
}

#if os(iOS)
public struct ConnectMobileView: UIViewRepresentable {
    public let url: URL

    public init(url: URL) { self.url = url }

    public func makeCoordinator() -> Coordinator { Coordinator() }

    public func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.allowsInlineMediaPlayback = true
        config.mediaTypesRequiringUserActionForPlayback = []
        let webView = WKWebView(frame: .zero, configuration: config)
        webView.uiDelegate = context.coordinator
        context.coordinator.bind(webView: webView, dashboard: url)
        webView.load(URLRequest(url: url))
        return webView
    }

    public func updateUIView(_ uiView: WKWebView, context: Context) {}

    public final class Coordinator: NSObject, WKUIDelegate {
        private weak var webView: WKWebView?
        private var observer: NSObjectProtocol?
        private var dashboardPort: Int?

        func bind(webView: WKWebView, dashboard: URL) {
            self.webView = webView
            // startLocalUi() binds a new loopback port for this engine.
            guard dashboard.scheme == "http", dashboard.host == "127.0.0.1",
                  let port = dashboard.port, port > 0 else { return }
            dashboardPort = port
            observer = NotificationCenter.default.addObserver(
                forName: .autoYouConnectDeepLink,
                object: nil,
                queue: .main
            ) { [weak self] note in
                guard let view = self?.webView, let current = view.url,
                      current.scheme == "http", current.host == "127.0.0.1", current.port == port,
                      let link = note.object as? String,
                      let data = try? JSONSerialization.data(withJSONObject: [link]),
                      let jsonArr = String(data: data, encoding: .utf8) else { return }
                view.evaluateJavaScript("window.__aycOpenLink && window.__aycOpenLink(\(jsonArr)[0]);")
            }
        }

        deinit {
            if let observer { NotificationCenter.default.removeObserver(observer) }
        }

        public func webView(
            _ webView: WKWebView,
            requestMediaCapturePermissionFor origin: WKSecurityOrigin,
            initiatedByFrame frame: WKFrameInfo,
            type: WKMediaCaptureType,
            decisionHandler: @escaping @MainActor (WKPermissionDecision) -> Void
        ) {
            guard webView === self.webView, frame.isMainFrame, let port = dashboardPort,
                  origin.protocol == "http", origin.host == "127.0.0.1", origin.port == port else {
                decisionHandler(.deny)
                return
            }
            decisionHandler(.prompt)
        }
    }
}
#endif
