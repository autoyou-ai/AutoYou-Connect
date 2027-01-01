// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// AutoYou Connect Chrome MV3 client: native browser WebRTC SCTP DataChannelManager
// (chunk/ACK, Fernet PBKDF2 /otp decrypt, /_autoyou/chat-files/v1 bidirectional
// files, and HTTP-via-SCTP remote web proxy) + local Rust
// Connect daemon companion.

'use strict';
(() => {
  const CHUNK_LIMIT = 1024;
  const MAX_REPLY = 128 * 1024 * 1024;
  const FILE_CHUNK = 256 * 1024;
  let state = { pc: null, dc: null, sessionId: null, serverName: '', url: '', ackWaiters: new Map(), httpWaiters: new Map(), reassembly: new Map() };

  const $ = (id) => document.getElementById(id);

  // Tabs
  for (const btn of document.querySelectorAll('.tab')) {
    btn.addEventListener('click', () => {
      for (const b of document.querySelectorAll('.tab')) b.setAttribute('aria-selected', String(b === btn));
      for (const p of document.querySelectorAll('main.panel')) p.classList.toggle('hidden', p.id !== 'view-' + btn.dataset.tab);
    });
  }
  $('open-full').onclick = () => chrome.runtime.sendMessage({ type: 'open-tab', url: chrome.runtime.getURL('connect.html') });

  const IDLE_STATUS = 'Connect to your AutoYou server from Chrome';
  const BROKEN_INVITE = 'This invite is not complete. Copy the whole invite from your AutoYou server and paste it again.';

  // An error whose message is written for the person. The technical cause goes to the console only.
  function plainError(text, detail) {
    if (detail) console.warn('AutoYou Connect:', detail);
    const err = new Error(text);
    err.plain = true;
    return err;
  }
  function errorText(err, fallback) {
    if (err?.plain) return err.message;
    console.warn('AutoYou Connect:', err);
    return fallback;
  }
  function fileSize(bytes) {
    if (bytes < 1024) return `${bytes} byte${bytes === 1 ? '' : 's'}`;
    const units = ['KB', 'MB', 'GB'];
    let value = bytes / 1024;
    let unit = 0;
    while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++; }
    return `${value < 10 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
  }

  function hex(buffer) {
    return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  async function sha256Hex(bytes) {
    const data = typeof bytes === 'string' ? new TextEncoder().encode(bytes) : bytes;
    return hex(await crypto.subtle.digest('SHA-256', data));
  }
  function b64Encode(bytes) {
    let bin = '';
    const u8 = new Uint8Array(bytes);
    for (let i = 0; i < u8.length; i += 0x8000) bin += String.fromCharCode(...u8.subarray(i, i + 0x8000));
    return btoa(bin);
  }
  function b64Decode(str) {
    const bin = atob(str);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function b64UrlDecode(str) {
    const clean = str.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    const pad = clean + '='.repeat((4 - (clean.length % 4)) % 4);
    return b64Decode(pad);
  }

  async function decryptFernetOtp(envelope, password) {
    let raw;
    try { raw = b64UrlDecode(envelope); } catch { throw plainError(BROKEN_INVITE, 'The /otp envelope is not valid base64.'); }
    if (raw.length < 89 || raw[16] !== 0x80) throw plainError(BROKEN_INVITE, 'Invalid encrypted /otp envelope.');
    const salt = raw.slice(0, 16);
    const token = raw.slice(16);
    const signed = token.slice(0, token.length - 32);
    const tag = token.slice(token.length - 32);
    const iv = token.slice(9, 25);
    const ct = token.slice(25, token.length - 32);

    const baseKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' }, baseKey, 256));
    const hmacKey = await crypto.subtle.importKey('raw', bits.slice(0, 16), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    if (!(await crypto.subtle.verify('HMAC', hmacKey, tag, signed))) throw plainError('The password does not match this invite. Check your server password and try again.');
    const aesKey = await crypto.subtle.importKey('raw', bits.slice(16, 32), { name: 'AES-CBC' }, false, ['decrypt']);
    const plain = await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, aesKey, ct);
    return new TextDecoder().decode(plain);
  }

  function secureServer(raw) {
    const server = new URL(raw);
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(server.hostname);
    if (server.username || server.password || server.search || server.hash ||
        (server.protocol !== 'https:' && !(local && server.protocol === 'http:'))) {
      throw plainError('Use HTTPS for a server on another computer.');
    }
    return server.href.replace(/\/+$/, '');
  }

  async function resolveCredentials(raw, password, code) {
    let body = raw.trim();
    if (body.startsWith('/otp')) body = body.slice(4).trim().replace(/\\n/g, '\n').trim();
    if (!body) throw plainError('Paste an invite or type your server address first.');
    if (/^autoyou-connect:/i.test(body)) throw plainError('That link opens in the AutoYou Connect app, not here. Paste an invite from your AutoYou server.');
    if (body.startsWith('{')) {
      let parsed;
      try { parsed = JSON.parse(body); } catch { throw plainError(BROKEN_INVITE, 'The /otp payload is not valid JSON.'); }
      const url = String(parsed.url || '').replace(/\/+$/, '');
      const otp = String(parsed.otp || code || '').trim();
      if (!url || !otp) throw plainError('This invite has no server address or pairing code. Get a new invite from your AutoYou server.');
      return { url, otp };
    }
    if (/^https?:\/\//i.test(body)) {
      if (!code.trim()) throw plainError('Enter the pairing code from your server, or the 6-digit code from your authenticator app.');
      return { url: body.replace(/\/+$/, ''), otp: code.trim() };
    }
    // An invite holds neither character, so this is an address without its start.
    if (/[.:]/.test(body)) throw plainError('Type the whole server address, starting with https://.');
    if (!password) throw plainError('This invite is locked. Enter your server password to open it.');
    const decrypted = JSON.parse(await decryptFernetOtp(body, password));
    return { url: String(decrypted.url || '').replace(/\/+$/, ''), otp: String(decrypted.otp || code || '').trim() };
  }

  const SAFE_BLOB_TYPES = new Set([
    'image/png', 'image/jpeg', 'image/webp', 'image/gif', 'image/avif',
    'audio/webm', 'audio/ogg', 'audio/opus', 'audio/mpeg', 'audio/wav', 'audio/mp4', 'audio/flac',
    'video/webm', 'video/mp4', 'video/quicktime', 'text/plain',
  ]);
  function safeBlobType(mime) {
    const clean = typeof mime === 'string' ? mime.trim().toLowerCase() : '';
    return SAFE_BLOB_TYPES.has(clean) ? clean : 'application/octet-stream';
  }
  function filterIceServers(list) {
    if (!Array.isArray(list)) return [];
    const out = [];
    for (const item of list.slice(0, 8)) {
      if (!item || typeof item !== 'object') continue;
      const rawUrls = typeof item.urls === 'string' ? [item.urls] : Array.isArray(item.urls) ? item.urls : [];
      const urls = rawUrls.filter((u) => typeof u === 'string' && u.length <= 256 && /^stuns?:|^turns?:/i.test(u.trim())).slice(0, 4);
      if (!urls.length) continue;
      const entry = { urls };
      if (typeof item.username === 'string' && item.username) entry.username = item.username;
      if (typeof item.credential === 'string' && item.credential) entry.credential = item.credential;
      out.push(entry);
    }
    return out;
  }

  const replies = new Map();
  function addBubble(text, mine = false, downloadBlob = null, filename = '', meta = {}) {
    const id = meta.original_message_id;
    const list = $('messages');
    const follow = mine || list.scrollHeight - list.scrollTop - list.clientHeight < 80;
    const el = replies.get(id) || document.createElement('div');
    el.className = 'bubble' + (mine ? ' mine' : '');
    el.replaceChildren(AutoYouRich.actions(text), AutoYouRich.render(text));
    if (id && meta.is_streaming) replies.set(id, el);
    else replies.delete(id);
    if (downloadBlob) {
      const link = document.createElement('a');
      link.href = URL.createObjectURL(downloadBlob);
      link.download = filename || 'download';
      link.textContent = ` · Save ${filename}`;
      link.style.color = 'inherit';
      const kind = downloadBlob.type.split('/')[0];
      if (['audio', 'video', 'image'].includes(kind)) {
        const media = document.createElement(kind === 'image' ? 'img' : kind);
        media.controls = true;
        media.preload = 'metadata';
        media.alt = filename;
        media.src = link.href;
        el.append(media);
      }
      const preview = AutoYouRich.file(filename, link.href);
      if (preview) el.append(preview);
      el.appendChild(link);
    }
    if (!el.isConnected) list.appendChild(el);
    if (follow) list.scrollTop = list.scrollHeight;
  }

  function nextId(prefix = 'chr') {
    return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
  }

  function timedReply(map, id, ms, transmit) {
    return new Promise((resolve, reject) => {
      const done = (result, error) => {
        clearTimeout(timer);
        map.delete(id);
        if (error) reject(error); else resolve(result);
      };
      const timer = setTimeout(() => done(null, plainError('Your AutoYou server stopped answering. Check your connection and try again.')), ms);
      map.set(id, done);
      try { Promise.resolve(transmit()).catch(error => done(null, error)); }
      catch (error) { done(null, error); }
    });
  }

  function resetChannel() {
    const failure = plainError('You are not connected to your AutoYou server.');
    for (const map of [state.ackWaiters, state.httpWaiters]) {
      for (const done of map.values()) done(null, failure);
    }
    state.reassembly.clear();
    const pc = state.pc;
    state.pc = null;
    state.dc = null;
    pc?.close();
    setConnectedUi(false);
  }

  async function sendEnvelope(type, payload, customId = null) {
    const channel = state.dc;
    if (!state.dc || state.dc.readyState !== 'open') throw plainError('You are not connected to your AutoYou server. Open the Server tab and connect first.', 'SCTP channel is not open.');
    const msg = {
      header: { message_id: customId || nextId(), message_type: type, timestamp: Date.now() / 1000, session_id: state.sessionId, user_id: 'autoyou_chrome' },
      payload,
    };
    const json = JSON.stringify(msg);
    const bytes = new TextEncoder().encode(json);
    if (bytes.length <= CHUNK_LIMIT) {
      state.dc.send(json);
      return;
    }
    if (bytes.length > MAX_REPLY) throw plainError('The message was too large.');
    const checksum = await sha256Hex(bytes);
    const chunkSize = 2400;
    const totalChunks = Math.ceil(bytes.length / chunkSize);
    const chunkId = nextId('chk');
    for (let i = 0; i < totalChunks; i++) {
      const slice = bytes.slice(i * chunkSize, (i + 1) * chunkSize);
      const key = `${chunkId}:${i}`;
      if (channel !== state.dc) throw plainError('The connection changed. Try again.');
      await timedReply(state.ackWaiters, key, 8000, () => channel.send(JSON.stringify({
        header: { message_id: nextId('f'), message_type: 'chunk', timestamp: Date.now() / 1000, session_id: state.sessionId, user_id: 'autoyou_chrome' },
        payload: { original_message_id: msg.header.message_id, original_message_type: type, chunk_data_b64: b64Encode(slice) },
        chunk_info: { chunk_id: chunkId, total_chunks: totalChunks, chunk_index: i, chunk_size: slice.length, total_size: bytes.length, checksum },
      })));
    }
  }

  async function onInboundMessage(raw) {
    if (raw instanceof ArrayBuffer) return;
    let msg;
    try { msg = JSON.parse(raw); } catch { return; }
    const type = msg?.header?.message_type;
    if (type === 'chunk' && msg.chunk_info) {
      const ci = msg.chunk_info;
      const id = ci.chunk_id;
      if (!id || typeof id !== 'string' || id.length > 256 ||
          !Number.isSafeInteger(ci.total_chunks) || ci.total_chunks < 1 || ci.total_chunks > 262144 ||
          !Number.isSafeInteger(ci.chunk_index) || ci.chunk_index < 0 || ci.chunk_index >= ci.total_chunks ||
          !Number.isSafeInteger(ci.total_size) || ci.total_size < 1 || ci.total_size > MAX_REPLY ||
          !/^[0-9a-f]{64}$/i.test(ci.checksum) || typeof msg.payload?.chunk_data_b64 !== 'string' ||
          msg.payload.chunk_data_b64.length > 65536) return;
      let part;
      try { part = b64Decode(msg.payload.chunk_data_b64); } catch { return; }
      if (!part.length || part.length !== ci.chunk_size) return;
      const now = Date.now();
      let reserved = 0;
      for (const [key, active] of state.reassembly) {
        if (now - active.last > 60000) state.reassembly.delete(key);
        else reserved += active.size;
      }
      let entry = state.reassembly.get(id);
      if (!entry) {
        if (state.reassembly.size >= 32 || reserved + ci.total_size > MAX_REPLY) return;
        entry = { total: ci.total_chunks, parts: new Map(), checksum: ci.checksum, size: ci.total_size, bytes: 0 };
        state.reassembly.set(id, entry);
      }
      if (entry.total !== ci.total_chunks || entry.size !== ci.total_size || entry.checksum !== ci.checksum) return;
      entry.last = now;
      if (!entry.parts.has(ci.chunk_index)) {
        if (entry.bytes + part.length > entry.size) return;
        entry.parts.set(ci.chunk_index, part);
        entry.bytes += part.length;
      }
      const ack = () => sendEnvelope('chunk_ack', { chunk_id: id, chunk_index: ci.chunk_index, total_chunks: ci.total_chunks, checksum: ci.checksum, original_message_id: msg.payload.original_message_id }).catch(() => {});
      if (entry.parts.size === entry.total) {
        state.reassembly.delete(ci.chunk_id);
        if (entry.bytes !== entry.size) return;
        const totalLen = entry.size;
        const full = new Uint8Array(totalLen);
        let offset = 0;
        for (let i = 0; i < entry.total; i++) { const part = entry.parts.get(i); full.set(part, offset); offset += part.length; }
        const channel = state.dc;
        if ((await sha256Hex(full)) === entry.checksum.toLowerCase() && state.dc === channel) {
          await ack();
          await onInboundMessage(new TextDecoder().decode(full));
        }
      } else await ack();
      return;
    }
    if (type === 'chunk_ack') {
      const fn = state.ackWaiters.get(`${msg.payload?.chunk_id}:${msg.payload?.chunk_index}`);
      if (fn) { state.ackWaiters.delete(`${msg.payload?.chunk_id}:${msg.payload?.chunk_index}`); fn(); }
      return;
    }
    if (type === 'ping') {
      sendEnvelope('pong', { ping_id: msg.header.message_id, nonce: msg.payload?.nonce }).catch(() => {});
      return;
    }
    if (type === 'chat') {
      const text = msg.payload?.message || msg.payload?.text || '';
      const meta = msg.payload?.metadata || {};
      if (text && !meta.is_progress) addBubble(text, false, null, '', meta);
      const ctx = msg.payload?.context || [];
      for (const item of ctx) {
        for (const att of (item.attachments || [])) {
          if (!att.file_ref && typeof att.data === 'string') {
            try {
              if (att.data.length > 48 * 1024 * 1024) throw Error();
              const raw = atob(att.data.replace(/^data:[^,]+,/, ''));
              if (att.size_bytes && Number(att.size_bytes) !== raw.length) throw Error();
              const bytes = Uint8Array.from(raw, ch => ch.charCodeAt(0));
              const blob = new Blob([bytes], { type: safeBlobType(att.mimetype) });
              addBubble(att.caption || att.filename || 'Attachment', false, blob, att.filename);
            } catch { addBubble('This attachment could not be opened. Ask for it again.'); }
          }
          if (att.file_ref) pullAttachment(att).catch((e) => addBubble(`Could not get ${att.filename || 'the file'}. ${errorText(e, 'Ask for it again.')}`, false));
        }
      }
      return;
    }
    if (type === 'http_response') {
      const rid = msg.payload?.request_id || msg.header.message_id;
      const waiter = state.httpWaiters.get(rid);
      if (waiter) { state.httpWaiters.delete(rid); waiter(msg.payload); }
    }
  }

  async function sctpHttp(method, url, body = null) {
    const rid = nextId('cf');
    const resp = await timedReply(state.httpWaiters, rid, 900000, () => sendEnvelope('http_request', {
      request_id: rid, method, url,
      headers: body ? { 'Content-Type': 'application/json' } : {},
      body: body ? JSON.stringify(body) : null,
      compressed: false,
    }, rid));
    resp.body = await bodyText(resp);
    return resp;
  }

  // The server packs longer replies, and sends some as base64.
  async function bodyText(resp) {
    if (typeof resp.body !== 'string') return resp.body ? JSON.stringify(resp.body) : '';
    if (!resp.compressed && !resp.body_base64 && resp.body_encoding !== 'base64') return resp.body;
    const bytes = b64Decode(resp.body);
    if (!resp.compressed) return new TextDecoder().decode(bytes);
    const format = bytes[0] === 0x1f && bytes[1] === 0x8b ? 'gzip' : 'deflate';
    const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream(format)).getReader();
    const parts = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_REPLY) {
        await reader.cancel();
        throw plainError('The reply was too large to open.');
      }
      parts.push(value);
    }
    return new Blob(parts).text();
  }

  async function chatFile(action, body, failed) {
    const resp = await sctpHttp('POST', `/_autoyou/chat-files/v1/${action}`, body);
    const code = resp.status_code || 200;
    if (code < 200 || code >= 300) throw plainError(failed, `${action} answered ${code}: ${resp.body.slice(0, 200)}`);
    try { return JSON.parse(resp.body || '{}'); } catch { throw plainError(failed, `${action} did not answer with JSON`); }
  }

  async function pullAttachment(att) {
    const { id, token } = att.file_ref;
    const size = Number(att.size_bytes ?? att.file_ref.size);
    if (!/^[0-9a-f]{32}$/.test(id) || !/^[0-9a-f]{64}$/.test(token) ||
        !Number.isSafeInteger(size) || size < 0 || size > MAX_REPLY) throw plainError('Ask for it again.');
    const chunks = [];
    let offset = 0;
    while (offset < size) {
      const parsed = await chatFile('read', { id, token, offset }, 'Ask for it again.');
      const bytes = b64Decode(parsed.data || '');
      if (bytes.length > FILE_CHUNK || bytes.length > size - offset ||
          (parsed.offset != null && parsed.offset !== offset)) throw plainError('Ask for it again.');
      chunks.push(bytes);
      offset += bytes.length;
      if (parsed.end || !bytes.length) break;
    }
    if (offset !== size) throw plainError('Ask for it again.', `got ${offset} of ${att.size_bytes} bytes`);
    const blob = new Blob(chunks, { type: safeBlobType(att.mimetype) });
    addBubble(`Received ${att.filename} (${fileSize(offset)})`, false, blob, att.filename);
  }

  async function uploadFile(file) {
    if (file.size > MAX_REPLY) throw plainError('Send files over 128 MB from the desktop app.');
    const buf = new Uint8Array(await file.arrayBuffer());
    const sha = await sha256Hex(buf);
    const id = crypto.randomUUID().replaceAll('-', '');
    const token = await sha256Hex(crypto.getRandomValues(new Uint8Array(32)));
    const refused = 'Your AutoYou server did not accept it. Try again, or send a smaller file.';
    await chatFile('begin', { id, token, filename: file.name, mimetype: file.type.split(';')[0] || 'application/octet-stream', size: buf.length }, refused);
    for (let offset = 0; offset < buf.length; offset += FILE_CHUNK) {
      const slice = buf.slice(offset, Math.min(offset + FILE_CHUNK, buf.length));
      await chatFile('append', { id, token, offset, data: b64Encode(slice) }, refused);
    }
    // The server sets `complete` only after its SHA-256 of the file matches ours.
    const verified = (await chatFile('finish', { id, token, sha256: sha }, refused)).complete === true;
    if (!verified) throw plainError(refused);
    await sendEnvelope('chat', {
      message: `Shared file: ${file.name}`,
      context: [{ type: 'attachments', attachments: [{ filename: file.name, mimetype: file.type.split(';')[0] || 'application/octet-stream', size_bytes: buf.length, file_ref: { id, token }, meta: { kind: 'file' } }] }],
    });
    addBubble(`Sent ${file.name} (${fileSize(buf.length)}${verified ? ' · Verified' : ''})`, true, file, file.name);
  }

  $('btn-connect').onclick = async () => {
    $('srv-error').textContent = '';
    $('btn-connect').disabled = true;
    try {
      const { url: address, otp } = await resolveCredentials($('srv-input').value, $('srv-password').value, $('srv-code').value);
      const url = secureServer(address);
      const authHash = await sha256Hex(`${otp}:${$('srv-password').value}`);
      const authRes = await fetch(`${url}/auth`, {
        method: 'POST', redirect: 'error', credentials: 'omit',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hash: authHash, client_display_name: 'Chrome Connect' }),
      });
      const authJson = await authRes.json();
      if (authRes.status === 429) throw plainError('Too many tries. Wait a few minutes, then try again.', authJson.error);
      if (!authRes.ok || !authJson.success) {
        throw plainError('Your AutoYou server did not accept the code or password. The code may have expired, so get a new one and try again.', authJson.error || 'Authentication failed.');
      }
      resetChannel();
      const rawSessionId = String(authJson.session_id || authJson.sessionId || '');
      if (!/^[A-Za-z0-9._-]{1,128}$/.test(rawSessionId)) {
        throw plainError('Your AutoYou server sent an unexpected session identifier. Try connecting again.', 'Invalid session_id');
      }
      state.sessionId = rawSessionId;
      state.serverName = authJson.server_name || authJson.serverName || 'AutoYou server';
      if (state.url !== url) {
        for (const file of $('messages').querySelectorAll('a[download]')) URL.revokeObjectURL(file.href);
        replies.clear();
        $('messages').replaceChildren();
        $('chat-input').value = readDraft(url);
      }
      state.url = url;

      const pc = new RTCPeerConnection({ iceServers: filterIceServers(authJson.iceServers) });
      state.pc = pc;
      const dc = pc.createDataChannel('chat');
      state.dc = dc;
      const opened = new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(plainError('Your AutoYou server did not connect in time. Check that it is online, then try again.', 'SCTP channel open timed out.')), 15000);
        dc.onopen = () => { clearTimeout(t); resolve(); };
        dc.onerror = () => { clearTimeout(t); reject(plainError('The connection to your AutoYou server failed. Try connecting again.', 'SCTP channel error.')); };
      });
      dc.onmessage = (ev) => { if (dc === state.dc) onInboundMessage(ev.data); };
      dc.onclose = () => { if (dc === state.dc) resetChannel(); };

      await pc.setLocalDescription(await pc.createOffer());
      await new Promise((r) => {
        if (pc.iceGatheringState === 'complete') return r();
        const t = setTimeout(r, 2500);
        pc.onicegatheringstatechange = () => { if (pc.iceGatheringState === 'complete') { clearTimeout(t); r(); } };
      });
      const sigRes = await fetch(`${url}/signal/${encodeURIComponent(state.sessionId)}`, {
        method: 'POST', redirect: 'error', credentials: 'omit',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'offer', sdp: pc.localDescription.sdp, client_display_name: 'Chrome Connect', platform: 'chrome' }),
      });
      const sigJson = await sigRes.json();
      if (!sigRes.ok || sigJson.type !== 'answer') throw plainError('Your AutoYou server could not finish connecting. Get a new invite and try again.', sigJson.error || 'Signaling failed.');
      await pc.setRemoteDescription({ type: 'answer', sdp: sigJson.sdp });
      await opened;
      setConnectedUi(true);
      document.querySelector('.tab[data-tab="chat"]').click();
    } catch (err) {
      $('srv-error').textContent = errorText(err, 'Could not connect to your AutoYou server. Check the address and your internet connection, then try again.');
    } finally {
      $('btn-connect').disabled = false;
    }
  };

  function setConnectedUi(on) {
    $('status-line').textContent = on ? `Connected · ${state.serverName}` : IDLE_STATUS;
    $('peer-label').textContent = on ? state.serverName : 'Not connected';
    $('btn-disconnect').classList.toggle('hidden', !on);
  }

  $('btn-disconnect').onclick = resetChannel;

  function draftKey(url) {
    const server = new URL(url);
    return 'ayc-draft:' + server.origin + server.pathname;
  }
  function readDraft(url) {
    try { return sessionStorage.getItem(draftKey(url)) || ''; } catch { return ''; }
  }
  function saveDraft(url, text) {
    try {
      if (text) sessionStorage.setItem(draftKey(url), text);
      else sessionStorage.removeItem(draftKey(url));
    } catch {}
  }
  $('chat-input').oninput = () => {
    if (state.url) saveDraft(state.url, $('chat-input').value);
  };
  $('chat-form').onsubmit = async (ev) => {
    ev.preventDefault();
    const text = $('chat-input').value.trim();
    if (!text) return;
    const destination = state.url;
    $('chat-input').value = '';
    $('chat-input').oninput();
    try {
      await sendEnvelope('chat', { message: text });
      if (state.url === destination) addBubble(text, true);
    } catch (err) {
      const restored = [text, readDraft(destination)].filter(Boolean).join('\n');
      saveDraft(destination, restored);
      if (state.url !== destination) return;
      $('chat-input').value = restored;
      addBubble(`Your message was not sent. ${errorText(err, 'Check your connection and try again.')}`, false);
    }
  };

  $('file-input').onchange = async (ev) => {
    for (const file of ev.target.files || []) {
      try { await uploadFile(file); } catch (err) { addBubble(`${file.name} was not sent. ${errorText(err, 'Check your connection and try again.')}`, false); }
    }
    ev.target.value = '';
  };

  $('web-form').onsubmit = async (ev) => {
    ev.preventDefault();
    $('web-output').textContent = 'Opening…';
    try {
      const resp = await sctpHttp('GET', $('web-path').value.trim() || '/');
      const code = resp.status_code || 200;
      const note = code >= 200 && code < 300 ? '' : `Your AutoYou server could not open this page (code ${code}).\n\n`;
      $('web-output').textContent = note + (resp.body || (note ? '' : 'This page is empty.'));
    } catch (err) {
      $('web-output').textContent = errorText(err, 'Could not open this page. Check your connection and try again.');
    }
  };

  // Daemon companion controls
  chrome.storage?.local.get(['daemonUrl', 'proxyAddr'], (saved) => {
    if (saved?.daemonUrl) $('daemon-url').value = saved.daemonUrl;
    if (saved?.proxyAddr) $('proxy-addr').value = saved.proxyAddr;
  });
  $('btn-open-daemon').onclick = () => {
    const url = $('daemon-url').value.trim();
    let local;
    try { local = new URL(url); } catch {}
    if (local?.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]'].includes(local.hostname) ||
        local.username || local.password || !local.port) {
      $('daemon-status').textContent = 'Paste the whole address that AutoYou Connect shows when it starts. It begins with http://127.0.0.1.';
      return;
    }
    $('daemon-status').textContent = '';
    chrome.storage?.local.set({ daemonUrl: local.origin });
    chrome.runtime.sendMessage({ type: 'open-tab', url });
  };
  $('btn-enable-proxy').onclick = () => {
    const [, host, port] = /^(?:http:\/\/)?(\[::1\]|127\.0\.0\.1|localhost):(\d{1,5})\/?$/i.exec($('proxy-addr').value.trim()) || [];
    if (!host || Number(port) < 1 || Number(port) > 65535) { $('proxy-status').textContent = 'Copy the address from AutoYou Connect and paste it here. It looks like 127.0.0.1:54321.'; return; }
    chrome.storage?.local.set({ proxyAddr: `${host}:${port}` });
    chrome.runtime.sendMessage({ type: 'set-proxy', host, port: Number(port) }, (res) => {
      $('proxy-status').textContent = res?.ok ? 'Chrome now browses through the other device.' : 'Could not change how Chrome connects. Try again.';
    });
  };
  $('btn-clear-proxy').onclick = () => {
    chrome.runtime.sendMessage({ type: 'set-proxy', host: '', port: 0 }, () => {
      $('proxy-status').textContent = 'Chrome now uses your normal connection.';
    });
  };
})();
