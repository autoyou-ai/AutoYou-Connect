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

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || typeof msg !== "object") return false;
  if (msg.type === "set-proxy") {
    const { host, port } = msg;
    if (!host || !port) {
      chrome.proxy.settings.clear({ scope: "regular" }, () => sendResponse({ ok: true, active: false }));
      return true;
    }
    chrome.proxy.settings.set(
      {
        value: {
          mode: "fixed_servers",
          rules: {
            singleProxy: { scheme: "http", host, port: Number(port) },
            bypassList: ["127.0.0.1", "localhost", "[::1]"],
          },
        },
        scope: "regular",
      },
      () => sendResponse({ ok: true, active: true, endpoint: `${host}:${port}` })
    );
    return true;
  }
  if (msg.type === "open-tab" && typeof msg.url === "string") {
    chrome.tabs.create({ url: msg.url });
    sendResponse({ ok: true });
    return false;
  }
  return false;
});
