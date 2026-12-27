# Chrome and other browsers

`platforms/chrome/extension/` is the Manifest V3 Chrome extension for AutoYou Connect:

1. **AutoYou server from the browser, with nothing to install on the computer** (the **Server**, **Chat and files** and **Web pages** tabs):
   - Connects directly from Chrome's side panel or full tab to **AutoYou-Server** using `/otp` invites (both Normal plaintext and Secure / Secure Professional PBKDF2-SHA256 + AES-128-CBC Fernet decryption via WebCrypto) or server URLs.
   - Implements the full `DataChannelManager` protocol over WebRTC SCTP (`chunk` + `chunk_ack` sliding window, SHA-256 verification), chat, voice/video call control, `/_autoyou/chat-files/v1` bidirectional file transfers, and HTTP-via-SCTP remote web fetching.
2. **AutoYou Connect on this computer** (the **This computer** tab):
   - Pairs with a local `autoyou-connect` desktop or CLI node (`http://127.0.0.1:7766/#token=…`) and can route Chrome's traffic through a shared Connect internet proxy with one click via `chrome.proxy`.
3. **Wire crate WASM compatibility:**
   - `crates/autoyou-connect-wire` has no async runtime or OS socket dependencies and includes a `wasm32`-safe clock path for WebAssembly builds.

## Loading in Chrome

1. Open `chrome://extensions` and turn on **Developer mode**.
2. Click **Load unpacked** and select `platforms/chrome/extension` from the Connect root.
3. Click the **AutoYou Connect** toolbar icon to open the side panel (or **Expand** for a full-tab workspace).
