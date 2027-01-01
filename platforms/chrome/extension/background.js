// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

chrome.runtime.onInstalled.addListener(() => {
  if (chrome.sidePanel && chrome.sidePanel.setPanelBehavior) {
    chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
  }
});

chrome.action.onClicked.addListener(async (tab) => {
  if (chrome.sidePanel && chrome.sidePanel.open && tab && tab.windowId) {
    try {
      await chrome.sidePanel.open({ windowId: tab.windowId });
      return;
    } catch {
      // Fall back to full workspace tab
    }
  }
  chrome.tabs.create({ url: chrome.runtime.getURL("connect.html") });
});

function isLoopbackHost(host) {
  return typeof host === "string" && ["127.0.0.1", "localhost", "::1", "[::1]"].includes(host.toLowerCase());
}

function isAllowedTabUrl(raw) {
  if (typeof raw !== "string") return false;
  if (raw === chrome.runtime.getURL("connect.html")) return true;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "http:" && isLoopbackHost(parsed.hostname) &&
      !parsed.username && !parsed.password && Boolean(parsed.port);
  } catch {
    return false;
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!sender || sender.id !== chrome.runtime.id) return false;
  if (!msg || typeof msg !== "object") return false;
  if (msg.type === "set-proxy") {
    const { host, port } = msg;
    if (!host || !port) {
      chrome.proxy.settings.clear({ scope: "regular" }, () => sendResponse({ ok: true, active: false }));
      return true;
    }
    const numPort = Number(port);
    if (!isLoopbackHost(host) || !Number.isInteger(numPort) || numPort < 1 || numPort > 65535) {
      sendResponse({ ok: false, error: "Proxy must point to a local AutoYou Connect address." });
      return false;
    }
    chrome.proxy.settings.set(
      {
        value: {
          mode: "fixed_servers",
          rules: {
            singleProxy: { scheme: "http", host, port: numPort },
            bypassList: ["127.0.0.1", "localhost", "[::1]"],
          },
        },
        scope: "regular",
      },
      () => sendResponse({ ok: true, active: true, endpoint: `${host}:${numPort}` })
    );
    return true;
  }
  if (msg.type === "open-tab" && isAllowedTabUrl(msg.url)) {
    chrome.tabs.create({ url: msg.url });
    sendResponse({ ok: true });
    return false;
  }
  return false;
});
