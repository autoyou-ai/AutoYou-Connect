/* AutoYou Connect UI — unified zero-build interface for macOS, Windows,
   Linux/WSL, Docker dashboard, iOS WKWebView, and Android WebView. */
'use strict';
(() => {
  const TAURI = window.__TAURI__;
  let desktopSharing;
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const hashParams = new URLSearchParams(location.hash.includes('token=') ? location.hash.slice(1) : '');
  let token = hashParams.get('token') || safeSession('get', 'ayc-token') || '';
  const launch = { call: hashParams.get('call'), video: hashParams.get('video') === '1', answer: hashParams.get('answer'), answerId: hashParams.get('call_id') };
  if (hashParams.get('token')) {
    safeSession('set', 'ayc-token', token);
    history.replaceState(null, '', location.pathname + '#/home');
  }

  function safeSession(op, key, value) {
    try { return op === 'get' ? sessionStorage.getItem(key) : sessionStorage.setItem(key, value); } catch { return null; }
  }
  function safeLocal(op, key, value) {
    try { return op === 'get' ? localStorage.getItem(key) : localStorage.setItem(key, value); } catch { return null; }
  }

  class ApiError extends Error {
    constructor(code, message) { super(message); this.code = code; }
  }

  let platform = { desktop: false, autostart: null, version: '', media_base: '', media_token: '' };

  function mediaEndpoint(path) {
    if (TAURI && platform.media_base && platform.media_token) {
      const sep = path.includes('?') ? '&' : '?';
      return `${platform.media_base}${path}${sep}token=${encodeURIComponent(platform.media_token)}`;
    }
    const sep = path.includes('?') ? '&' : '?';
    return `${path}${sep}token=${encodeURIComponent(token)}`;
  }

  function fileUrl(id, download = false) {
    return mediaEndpoint(`/api/file/${encodeURIComponent(id)}${download ? '?download=1' : ''}`);
  }

  async function api(command, body = {}) {
    if (TAURI) {
      try { return await TAURI.core.invoke('api', { command, body }); }
      catch (e) { throw new ApiError((e && e.code) || 'error', (e && e.message) || String(e)); }
    }
    let response;
    try {
      response = await fetch('/api/' + command, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-connect-token': token },
        body: JSON.stringify(body),
      });
    } catch {
      throw new ApiError('offline', 'AutoYou Connect is not running. Start it, then reload this page.');
    }
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new ApiError(data.code || 'error', data.error || 'Something went wrong.');
    return data;
  }

  async function native(command, args = {}) {
    if (!TAURI) return null;
    return TAURI.core.invoke(command, args);
  }

  function listen(handler) {
    if (TAURI) { TAURI.event.listen('connect', (event) => handler(event.payload)); return; }
    const source = new EventSource('/api/events?token=' + encodeURIComponent(token));
    source.onmessage = (message) => { try { handler(JSON.parse(message.data)); } catch { /* ignore */ } };
    source.onerror = () => { source.close(); setTimeout(() => listen(handler), 2000); };
  }

  function rewriteServerProxyUrl(rawHref, conversation) {
    if (!conversation?.server || !conversation?.proxy_url || !rawHref) return null;
    let parsed;
    let proxy;
    try {
      parsed = new URL(rawHref);
      proxy = new URL(conversation.proxy_url);
    } catch {
      return null;
    }
    if (parsed.protocol !== 'http:') return null;
    const host = parsed.hostname.toLowerCase();
    if (!['127.0.0.1', 'localhost', '::1', '[::1]'].includes(host)) return null;
    const target = new URL(`${parsed.pathname || '/'}${parsed.search}${parsed.hash || ''}`, proxy.origin);
    if (conversation.proxy_token && !target.searchParams.has('autoyou_token')) {
      target.searchParams.set('autoyou_token', conversation.proxy_token);
    }
    return target.toString();
  }

  async function openUrl(url) {
    if (TAURI) return native('open_url', { url });
    window.open(url, '_blank', 'noopener');
  }

  // ---------- DOM helpers ----------
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value == null || value === false) continue;
      if (key === 'class') el.className = value;
      else if (key === 'text') el.textContent = value;
      else if (key.startsWith('on') && typeof value === 'function') el.addEventListener(key.slice(2), value);
      else if (value === true) el.setAttribute(key, '');
      else el.setAttribute(key, value);
    }
    if (attrs?.onclick && !el.matches('a,button,input,select,textarea,label,summary') && !attrs.onkeydown) {
      el.tabIndex = 0;
      if (!attrs.role) el.setAttribute('role', 'button');
      el.addEventListener('keydown', event => {
        if (event.target === el && (event.key === 'Enter' || event.key === ' ')) {
          event.preventDefault();
          el.click();
        }
      });
    }
    append(el, children);
    return el;
  }
  function append(el, children) {
    for (const child of children.flat(Infinity)) {
      if (child == null || child === false) continue;
      el.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return el;
  }
  function s(tag, attrs, ...children) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value == null || value === false) continue;
      if (key.startsWith('on') && typeof value === 'function') el.addEventListener(key.slice(2), value);
      else el.setAttribute(key, value);
    }
    for (const child of children.flat(Infinity)) {
      if (child == null || child === false) continue;
      el.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return el;
  }
  function icon(name, cls = 'icon') {
    return s('svg', { class: cls, 'aria-hidden': 'true' }, s('use', { href: '#i-' + name }));
  }
  function button(label, { kind = '', iconName, onclick, title, size = '', type = 'button', disabled } = {}) {
    const cls = ['btn', kind, size, label ? '' : 'icon-only'].filter(Boolean).join(' ');
    return h('button', { class: cls, type, onclick, title, 'aria-label': label ? null : title, disabled },
      iconName ? icon(iconName, 'icon sm') : null, label || null);
  }
  async function busy(btn, work) {
    btn.setAttribute('aria-busy', 'true'); btn.disabled = true;
    try { return await work(); } finally { btn.removeAttribute('aria-busy'); btn.disabled = false; }
  }

  const HUES = ['#3821c4', '#0a6fd1', '#7b3fd0', '#c2417a', '#1f8a68', '#b4690e'];
  function hue(text) {
    let hash = 0;
    for (const ch of String(text || '')) hash = (hash * 31 + ch.codePointAt(0)) >>> 0;
    return HUES[hash % HUES.length];
  }
  function initials(name) {
    const words = String(name || '?').trim().split(/\s+/).filter(Boolean);
    const letters = words.length > 1 ? words[0][0] + words[1][0] : (words[0] || '?').slice(0, 2);
    return letters.toUpperCase();
  }
  function avatar(name, key, { size = '', status, server = false } = {}) {
    return h('span', { class: 'avatar ' + size, style: 'background:' + hue(key || name), 'aria-hidden': 'true' },
      server ? icon('server', 'icon sm') : initials(name),
      status ? h('span', { class: 'dot ' + status }) : null);
  }
  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + ' MB';
    return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
  }
  function formatDuration(sec) {
    const s2 = Math.max(0, Math.floor(sec || 0));
    const m = Math.floor(s2 / 60);
    const r = s2 % 60;
    return `${String(m).padStart(2, '0')}:${String(r).padStart(2, '0')}`;
  }
  function ago(ms) {
    if (!ms) return 'never';
    const seconds = Math.max(0, (Date.now() - ms) / 1000);
    if (seconds < 60) return 'just now';
    if (seconds < 3600) return Math.round(seconds / 60) + ' min ago';
    if (seconds < 86400) return Math.round(seconds / 3600) + ' h ago';
    return new Date(ms).toLocaleDateString();
  }
  function clock(ms) { return new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); }
  async function copy(text, what = 'Link') {
    try { await navigator.clipboard.writeText(text); toast(what + ' copied'); }
    catch { toast('Select the text and copy it.', { error: true }); }
  }

  // ---------- Toasts and dialogs ----------
  function toast(message, { error = false, timeout = 4200 } = {}) {
    const close = h('button', { type: 'button', 'aria-label': 'Dismiss' }, icon('x', 'icon sm'));
    const el = h('div', { class: 'toast' + (error ? ' error' : '') }, h('div', { class: 'body' }, message), close);
    close.onclick = () => el.remove();
    document.getElementById('toasts').append(el);
    setTimeout(() => el.remove(), error ? timeout * 1.6 : timeout);
  }

  const dialogStack = [];
  function dialog(build, { wide = false, dismissible = true, label = 'Dialog' } = {}) {
    const previous = document.activeElement;
    const box = h('div', { class: 'dialog' + (wide ? ' wide' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': label });
    const scrim = h('div', { class: 'scrim' }, box);
    const handle = {
      el: box,
      close() {
        scrim.remove();
        const index = dialogStack.indexOf(handle);
        if (index >= 0) dialogStack.splice(index, 1);
        if (previous && previous.focus && document.contains(previous)) previous.focus();
        if (handle.onclose) handle.onclose();
        flushRender();
      },
    };
    scrim.addEventListener('mousedown', (event) => { if (dismissible && event.target === scrim) handle.close(); });
    scrim.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && dismissible) { event.stopPropagation(); handle.close(); }
      if (event.key === 'Tab') trapFocus(box, event);
    });
    build(box, handle);
    document.getElementById('layer').append(scrim);
    dialogStack.push(handle);
    const first = box.querySelector('[autofocus], input, textarea, button.primary, button');
    if (first) requestAnimationFrame(() => {
      if (dialogStack.at(-1) === handle && !box.contains(document.activeElement)) first.focus();
    });
    return handle;
  }
  function trapFocus(box, event) {
    const items = [...box.querySelectorAll('button, [href], input, textarea, select, [tabindex]:not([tabindex="-1"])')].filter((el) => !el.disabled && el.offsetParent !== null);
    if (!items.length) return;
    const first = items[0]; const last = items[items.length - 1];
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
    else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
  }
  function dialogHead(title, subtitle, api2) {
    return h('div', { class: 'dialog-head' },
      h('div', {}, h('h2', { text: title }), subtitle ? h('p', { class: 'muted', text: subtitle }) : null),
      button('', { kind: 'ghost', iconName: 'x', title: 'Close', size: 'sm', onclick: () => api2.close() }));
  }
  function confirmDialog({ title, body, confirm, danger = false }) {
    return new Promise((resolve) => {
      let answered = false;
      const d = dialog((box, api2) => {
        append(box, [
          dialogHead(title, null, api2),
          h('p', { class: 'muted', text: body }),
          h('div', { class: 'dialog-foot' },
            button('Cancel', { onclick: () => api2.close() }),
            button(confirm, { kind: danger ? 'danger solid' : 'primary', onclick: () => { answered = true; api2.close(); resolve(true); } })),
        ]);
      }, { label: title });
      d.onclose = () => { if (!answered) resolve(false); };
    });
  }

  // ---------- Bespoke Illustrations ----------
  function illustrationHero() {
    return s('svg', { width: '132', height: '76', viewBox: '0 0 132 76', fill: 'none', 'aria-hidden': 'true' },
      s('circle', { cx: '32', cy: '38', r: '26', stroke: 'var(--primary)', 'stroke-opacity': '0.2', 'stroke-width': '1.5', 'stroke-dasharray': '4 4' }),
      s('circle', { cx: '100', cy: '38', r: '26', stroke: 'var(--signal)', 'stroke-opacity': '0.25', 'stroke-width': '1.5', 'stroke-dasharray': '4 4' }),
      s('path', { d: 'M32 38 C 54 14, 78 62, 100 38', stroke: 'var(--primary)', 'stroke-width': '2.5' }),
      s('circle', { r: '4', fill: 'var(--signal)' },
        s('animateMotion', { dur: '2.4s', repeatCount: 'indefinite', path: 'M32 38 C 54 14, 78 62, 100 38' })),
      s('circle', { cx: '32', cy: '38', r: '12', fill: 'var(--primary)' }),
      s('circle', { cx: '100', cy: '38', r: '12', fill: 'var(--signal)' }),
      s('path', { d: 'M28 38l3 3 5-6', stroke: '#fff', 'stroke-width': '2', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }),
      s('path', { d: 'M96 38h8M100 34v8', stroke: '#fff', 'stroke-width': '2', 'stroke-linecap': 'round' })
    );
  }

  function illustrationEmptyChat() {
    return s('svg', { class: 'art', viewBox: '0 0 160 96', fill: 'none', 'aria-hidden': 'true' },
      s('ellipse', { cx: '80', cy: '78', rx: '54', ry: '10', fill: 'currentColor', 'fill-opacity': '0.08' }),
      s('rect', { x: '22', y: '24', width: '52', height: '36', rx: '12', fill: 'currentColor', 'fill-opacity': '0.14', stroke: 'currentColor', 'stroke-width': '2' }),
      s('rect', { x: '86', y: '18', width: '52', height: '36', rx: '12', fill: 'var(--signal)', 'fill-opacity': '0.16', stroke: 'var(--signal)', 'stroke-width': '2' }),
      s('path', { d: 'M74 42h12', stroke: 'currentColor', 'stroke-width': '2.5', 'stroke-dasharray': '3 4', 'stroke-linecap': 'round' }),
      s('circle', { cx: '40', cy: '42', r: '3', fill: 'currentColor' }),
      s('circle', { cx: '48', cy: '42', r: '3', fill: 'currentColor' }),
      s('circle', { cx: '56', cy: '42', r: '3', fill: 'currentColor' }),
      s('path', { d: 'M104 36h16M104 42h10', stroke: 'var(--signal)', 'stroke-width': '2.2', 'stroke-linecap': 'round' })
    );
  }

  function illustrationFiles() {
    return s('svg', { class: 'art', viewBox: '0 0 160 96', fill: 'none', 'aria-hidden': 'true' },
      s('rect', { x: '42', y: '18', width: '44', height: '56', rx: '8', fill: 'currentColor', 'fill-opacity': '0.12', stroke: 'currentColor', 'stroke-width': '2' }),
      s('rect', { x: '74', y: '24', width: '44', height: '56', rx: '8', fill: 'var(--surface)', stroke: 'var(--signal)', 'stroke-width': '2' }),
      s('path', { d: 'M96 62V40M88 48l8-8 8 8', stroke: 'var(--signal)', 'stroke-width': '2.4', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }),
      s('circle', { cx: '56', cy: '34', r: '5', fill: 'currentColor', 'fill-opacity': '0.45' })
    );
  }

  // ---------- State ----------
  let S = null;
  const messages = {};
  const transfersById = new Map();
  const unread = {};
  let route = { name: 'home', id: null, tab: 'chat' };
  let selectedMapNode = null;
  let refreshTimer = null;
  let lastSignature = '';
  let renderPending = false;
  const drafts = Object.create(null);
  const previews = new Map();
  function setDraft(id, text) {
    drafts[id] = text;
    safeSession('set', 'ayc-draft:' + id, text);
  }
  function previewRow(key, text) {
    const row = h('div', { class: 'msg reading', 'aria-busy': 'true' }, AutoYouRich.render(text));
    row.dataset.preview = key;
    row.dataset.key = key;
    row.previewText = text;
    return row;
  }
  const stagedFiles = Object.create(null); // conversation -> Array<{ file?, path?, name, size, mime }>
  const loading = new Set();
  const MY_SPACE = 'space';

  // A time that only moved is not a change. Opening Personal Agents contacts each server, which
  // updates last_seen_ms; redrawing for that would contact the servers again, without end.
  function signature(state) {
    return JSON.stringify(state, (key, value) => (['rtt_ms', 'transferred', 'speed_bps'].includes(key) ? undefined : key === 'last_seen_ms' ? Boolean(value) : value));
  }

  function userBusy() {
    const active = document.activeElement;
    if (voiceRec.active || (window.getSelection && !window.getSelection().isCollapsed)) return true;
    // The chat transcript keeps its players mounted while new messages arrive.
    for (const media of document.querySelectorAll('video.att-video, audio')) {
      if (!media.closest('.messages') && !media.paused && !media.ended) return true;
    }
    return Boolean(active && active.closest && active.closest('#main') && /^(INPUT|TEXTAREA|SELECT)$/.test(active.tagName)
      && !active.readOnly && !active.closest('.composer'));
  }

  function flushRender() {
    if (renderPending && !userBusy() && !dialogStack.length) { renderPending = false; render(); }
  }

  let reviewingLocal = false;
  async function reviewLocalRequest(request) {
    if (!request || reviewingLocal || dialogStack.length) return;
    reviewingLocal = true;
    try {
      const approve = await confirmDialog({title:'Allow Local Pair?', body:'A device at ' + request.address + ' wants to connect without a password. Allow only a request you recognize.', confirm:'Allow once'});
      const result = await api('local-pair-decide', {id:request.id,approve});
      if (!result.decided) toast('This request has expired.');
    } catch(error) {toast(error.message,{error:true});}
    finally {reviewingLocal = false;}
  }

  async function refresh(force = false) {
    try {
      const next = await api('state');
      if (next.settings) {
        document.documentElement.dataset.os = next.settings.os || '';
        document.documentElement.dataset.shell = next.settings.shell || '';
      }
      for (const t of (next.active_transfers || [])) transfersById.set(t.id, t);
      const sig = signature(next);
      S = next;
      void reviewLocalRequest(next.local_requests?.[0]);
      await refreshCloudSignIn();
      if (!force && sig === lastSignature) return;
      lastSignature = sig;
      if (!force && (userBusy() || dialogStack.length)) { renderPending = true; renderNav(); return; }
      render();
    } catch (error) {
      renderFatal(error);
    }
  }
  function refreshSoon() {
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => refresh(false), 150);
  }

  function callsInBrowser() {
    const noMedia = !(navigator.mediaDevices && navigator.mediaDevices.getUserMedia);
    return Boolean(TAURI && ((S && S.settings.calls_in_browser) || noMedia));
  }

  // A device set to Join only hosts no space, even when the switch is still on.
  const hostsSpace = () => S.my_space.enabled && S.sharing.accepting !== false;

  function connections() {
    if (!S) return [];
    const list = [];
    if (hostsSpace()) {
      list.push({
        id: MY_SPACE, kind: 'my-space', name: 'Your space', key: S.me.id, status: 'online',
        members: S.my_space.members, space: true, apps: S.apps.map((a) => a.name), session: null, server: false,
      });
    }
    for (const space of S.spaces) {
      list.push({
        id: space.id, kind: 'joined', name: space.name || 'Device ' + space.short_id, key: space.id, status: space.status,
        session: space.session, transport: space.transport, rtt: space.rtt_ms, apps: space.apps || [],
        members: space.members || [], space: space.space, error: space.error, short: space.short_id,
        server: Boolean(space.server), server_url: space.server_url, proxy_url: space.proxy_url, proxy_token: space.proxy_token,
        pairing_mode: space.pairing_mode,
      });
    }
    if (!hostsSpace()) {
      for (const visitor of S.visitors) {
        if (list.some((c) => c.id === visitor.id)) continue;
        list.push({
          id: visitor.id, kind: 'visitor', name: visitor.name || 'Device ' + visitor.short_id, key: visitor.id, status: 'online',
          session: visitor.session, transport: visitor.transport, rtt: visitor.rtt_ms, apps: [], members: [], short: visitor.short_id, server: false,
          peer_link: visitor.pairing_mode === 'peer_link',
        });
      }
    }
    return list;
  }
  function findConnection(id) { return connections().find((c) => c.id === id); }

  const STATUS_TEXT = {
    online: 'Online', connecting: 'Connecting', offline: 'Offline, reconnecting', paused: 'Disconnected',
    needs_invite: 'Needs a new invite', needs_password: 'Needs the password',
  };
  const ROLE_TEXT = {
    both: { short: 'Both', sub: 'Host and join', desc: 'Other devices can connect to this one, and this one can connect to others.' },
    host: { short: 'Host', sub: 'Host only', desc: 'Other devices can connect to this one. It does not connect to others.' },
    client: { short: 'Join', sub: 'Join only', desc: 'This device connects to others. Nobody can connect to it, except with a Peer Link invitation that you accept or make.' },
  };
  function connectionHint() {
    if (S.role === 'client') return 'Choose Join and paste the link you received.';
    if (S.role === 'host') return 'Choose Invite someone and send them the link privately.';
    return 'Invite someone or join with a private link.';
  }
  const MODE_TEXT = {
    invite: { title: 'Invite links', desc: 'Each link works once and expires after 10 minutes. Nobody types a password.', badge: 'Recommended', status: 'People join with single-use invite links' },
    link: { title: 'A shareable link', desc: 'One link anyone can use until you reset it. Good for a group or a hosted space.', status: 'People join with your shareable link' },
    password: { title: 'Link and password', desc: 'People need the link and a password you choose.', status: 'People join with your link and password' },
    password_totp: { title: 'Link, password and code', desc: 'Adds a 6-digit code from an authenticator app. The strongest option.', status: 'People join with your link, password and a code' },
  };
  const PERMISSIONS = [
    ['chat', 'Chat'], ['browser', 'Web apps'], ['files', 'Files and media'], ['media', 'Voice, video and desktop'], ['proxy', 'Internet'], ['pap', 'Personal Agents'], ['control', 'Remote control (also requires approval when sharing)'],
  ];
  const TRANSFER_TEXT = { sending: 'Sending', receiving: 'Receiving', completed: 'Done', failed: 'Failed', cancelled: 'Cancelled' };
  const OS_TEXT = { macos: 'macOS', windows: 'Windows', linux: 'Linux', ios: 'iOS', android: 'Android' };
  const SERVER_PAGES_HINT = 'Use its AutoYou pages as if you were at that computer.';
  // A Peer Link device can also open in the browser, but it is a phone or computer, not an AutoYou server.
  const isPeerLink = (c) => Boolean(c && c.pairing_mode === 'peer_link');
  const looksLikeServer = (c) => Boolean(c && c.server && !isPeerLink(c));
  const SERVER_CALL_HINT = 'Calls to an AutoYou server are not available in Connect yet. Send a voice message instead.';
  const pagesHint = (c) => (isPeerLink(c) ? 'See the apps it shares.' : SERVER_PAGES_HINT);
  const isUp = (c) => c.status === 'online' || c.status === 'connecting';
  // Only devices joined with an invite link reconnect by themselves. Peer Link needs a new invitation each time.
  const statusText = (c) => ((c.status === 'offline' && (c.server || c.pairing_mode)) || (isPeerLink(c) && !isUp(c)) ? STATUS_TEXT.paused : STATUS_TEXT[c.status]);
  const ACCESS_KEY_HINT = 'Only needed to open this address from another program on this computer.';
  function plural(n, one, many = one + 's') { return n + ' ' + (n === 1 ? one : many); }
  function sentence(id) {
    const text = String(id || '').replace(/_/g, ' ').trim();
    return text ? text[0].toUpperCase() + text.slice(1) : '';
  }
  function targetText(target) {
    const port = /^(?:[a-z]+:\/\/(?:localhost|127\.0\.0\.1|\[::1\]):)?(\d+)\/?$/i.exec(String(target));
    return port ? 'Port ' + port[1] + ' on this computer' : target;
  }
  // Every kind of connection is encrypted, and that is the part people need to know. The names stay in the docs.
  function transportText(transport) { return transport ? 'Encrypted' : ''; }
  function delayText(ms) { return Math.round(ms) + ' ms delay'; }
  function isInternet(app) { return ['internet', 'web-proxy', 'lan-proxy'].includes(app); }
  function localAddress(url) { return String(url || '').replace(/\?.*$/, '').replace(/^http:\/\//, '').replace(/\/$/, ''); }

  // ---------- Routing ----------
  function parseRoute() {
    const parts = location.hash.replace(/^#\/?/, '').split('/');
    const name = parts[0] || 'home';
    if (name === 'c' && parts[1]) {
      const id = decodeURIComponent(parts[1]);
      route = { name: 'convo', id, tab: route.id === id ? route.tab : 'chat' };
    } else {
      route = { name: ['home', 'agents', 'pairing', 'sharing', 'devices', 'settings'].includes(name) ? name : 'home', id: null, tab: 'chat' };
    }
  }
  function go(path) { if (location.hash !== '#' + path) location.hash = path; else { parseRoute(); render(); } }

  // ---------- Render ----------
  function render() {
    if (!S) return;
    if (!S.onboarded) { renderOnboarding(); }
    renderNav();
    const main = document.getElementById('main');
    const scroll = main.scrollTop;
    const oldBody = document.getElementById('convo-body');
    const sameConvo = Boolean(oldBody && oldBody.dataset.id === route.id && oldBody.dataset.tab === route.tab);
    const stick = !sameConvo || oldBody.scrollHeight - oldBody.scrollTop - oldBody.clientHeight < 80;
    const keep = sameConvo ? oldBody.scrollTop : 0;
    const active = document.activeElement;
    const composerFocused = Boolean(active && active.closest && active.closest('.composer'));
    const reuseChat = route.name === 'convo' && sameConvo && route.tab === 'chat' && findConnection(route.id);
    if (!reuseChat) {
      for (const media of main.querySelectorAll('audio,video')) media.pause();
      main.replaceChildren();
    }
    renderPending = false;
    if (route.name === 'convo') {
      renderConvo(main, reuseChat ? oldBody : null);
      const body = document.getElementById('convo-body');
      // Only messages open at the end. Everything else starts at the top and keeps its place when drawn again.
      if (body && !body.querySelector('.messages')) body.scrollTop = keep;
      else if (body && stick) requestAnimationFrame(() => {
        if (body.isConnected && body.scrollTop >= keep - 1) body.scrollTop = body.scrollHeight;
      });
      if (composerFocused && !reuseChat) { const input = main.querySelector('.composer textarea'); if (input && !input.disabled) input.focus(); }
    } else if (route.name === 'agents') renderAgents(main);
    else if (route.name === 'pairing') renderPairing(main);
    else if (route.name === 'sharing') renderSharing(main);
    else if (route.name === 'devices') renderDevices(main);
    else if (route.name === 'settings') renderSettings(main);
    else renderHome(main);
    if (route.name !== 'convo') main.scrollTop = scroll;
  }
  document.addEventListener('focusout', () => setTimeout(flushRender, 0));
  document.addEventListener('selectionchange', flushRender);
  document.addEventListener('pause', flushRender, true);

  function renderNav() {
    for (const link of document.querySelectorAll('.nav-item[data-route]')) {
      if (link.dataset.route === route.name) link.setAttribute('aria-current', 'page'); else link.removeAttribute('aria-current');
    }
    const currentRole = S.role || 'both';
    const roleSub = document.getElementById('brand-role-sub');
    if (roleSub) roleSub.textContent = (ROLE_TEXT[currentRole] || ROLE_TEXT.both).sub;
    const roleBar = document.getElementById('nav-role');
    if (roleBar) {
      roleBar.replaceChildren(...['both', 'host', 'client'].map((r) =>
        h('button', {
          type: 'button', class: 'role-pill', 'aria-pressed': String(currentRole === r),
          title: ROLE_TEXT[r].desc,
          onclick: async () => {
            if (currentRole === r) return;
            try { await api('role', { role: r }); toast('Role: ' + ROLE_TEXT[r].sub); refresh(true); }
            catch (e) { toast(e.message, { error: true }); }
          },
        }, ROLE_TEXT[r].short)));
    }

    document.querySelector('.nav-foot [data-action="invite"]').classList.toggle('hidden', currentRole === 'client');
    document.querySelector('.nav-foot [data-action="join"]').classList.toggle('hidden', currentRole === 'host');

    const online = S.devices.filter((d) => d.online).length;
    const badge = document.getElementById('nav-online');
    badge.textContent = String(online);
    badge.classList.toggle('hidden', online === 0);
    badge.title = online + ' connected now';

    const papBadge = document.getElementById('nav-pap-badge');
    if (papBadge) {
      const pap = S.pap || {};
      const pendingApprovals = Number(pap.pending_approvals_count || 0) + (S.personal_agents?.waiting || 0);
      const sharedAgents = Number(pap.shared_agents_count || 0) + (S.personal_agents?.shared || 0);
      if (pendingApprovals > 0) {
        papBadge.textContent = String(pendingApprovals);
        papBadge.className = 'badge danger';
        papBadge.title = plural(pendingApprovals, 'request') + ' waiting for you';
      } else if (sharedAgents > 0) {
        papBadge.textContent = String(sharedAgents);
        papBadge.className = 'badge';
        papBadge.title = plural(sharedAgents, 'shared agent');
      } else {
        papBadge.className = 'badge hidden';
      }
    }

    const list = document.getElementById('nav-connections');
    list.replaceChildren();
    const items = connections();
    if (!items.length) {
      list.append(h('li', { class: 'subtle', style: 'padding:6px 12px' }, 'No connections yet'));
    }
    for (const c of items) {
      const current = route.name === 'convo' && route.id === c.id;
      list.append(h('li', {}, h('a', { class: 'nav-item', href: '#/c/' + encodeURIComponent(c.id), 'aria-current': current ? 'page' : null },
        avatar(c.name, c.key, { size: 'sm', status: c.status, server: looksLikeServer(c) }),
        h('span', { class: 'grow', text: c.name }),
        unread[c.id] ? h('span', { class: 'badge', 'aria-label': unread[c.id] + ' unread', text: String(unread[c.id]) }) : null)));
    }

    renderTransferSummary();
  }

  function renderTransferSummary() {
    const navTx = document.getElementById('nav-transfers');
    const activeTx = [...transfersById.values()].filter((t) => t.status === 'sending' || t.status === 'receiving');
    if (navTx) {
      navTx.classList.toggle('hidden', activeTx.length === 0);
      if (activeTx.length) {
        const first = activeTx[0];
        const pct = first.size ? Math.min(100, Math.round((first.transferred / first.size) * 100)) : 0;
        navTx.replaceChildren(
          h('div', { style: 'display:flex;justify-content:space-between;font-weight:650' },
            h('span', { text: `${activeTx.length} transfer${activeTx.length > 1 ? 's' : ''}` }),
            h('span', { text: first.speed_bps ? formatBytes(first.speed_bps) + '/s' : pct + '%' })),
          h('div', { class: 'progress-track' }, h('div', { class: 'progress-fill', style: `width:${pct}%` }))
        );
      }
    }
  }

  function renderFatal(error) {
    const main = document.getElementById('main');
    main.replaceChildren(h('div', { class: 'page' }, h('div', { class: 'empty' },
      h('h2', { text: 'AutoYou Connect is not reachable' }),
      h('p', { text: error.message }),
      button('Try again', { kind: 'primary', onclick: () => refresh(true) }))));
  }

  // ----- Command Palette (Cmd+K / Ctrl+K) -----
  function openPalette() {
    if (!S) return;
    dialog((box, api2) => {
      const search = h('input', { class: 'input', placeholder: 'Find a device or an action…', autofocus: true, 'aria-label': 'Search' });
      const ul = h('ul', { class: 'palette-list', role: 'listbox' });
      const entries = [
        ...connections().map((c) => ({ icon: looksLikeServer(c) ? 'server' : 'chat', title: c.name, sub: isPeerLink(c) ? 'Peer Link' : c.server ? 'AutoYou server' : (statusText(c) || ''), run: () => go('/c/' + encodeURIComponent(c.id)) })),
        S.role === 'client' ? null : { icon: 'link', title: 'Invite someone (link or QR code)', sub: '⌘I', run: openInvite },
        S.role === 'host' ? null : { icon: 'join', title: 'Join a device or server', sub: '⌘J', run: () => openJoin('') },
        { icon: 'agent', title: 'Personal Agents', sub: 'Share and approve', run: () => go('/agents') },
        S.role === 'client' ? null : { icon: 'qr', title: 'Invite a device to your agents (QR code)', sub: 'Personal Agents', run: () => { agentsTab = 'offline'; go('/agents'); } },
        { icon: 'shield', title: 'Pause all shared agents', sub: 'Safety', run: async () => {
          try { const r = await api('pap-kill-switch'); toast('Paused ' + plural(r.disabled_count || 0, 'shared agent') + '.'); refresh(true); }
          catch (e) { toast(e.message, { error: true }); }
        } },
        { icon: 'link', title: 'Ways to connect', sub: 'Telegram, Local, Auto' + (platform.store ? '' : ', Cloud') + (S.bluetooth_available === false ? '' : ', Bluetooth'), run: () => go('/pairing') },
        S.role === 'client' ? null : { icon: 'apps', title: 'Share an app or your internet connection', sub: 'Sharing', run: () => { shareFocus = true; go('/sharing'); } },
        { icon: 'bolt', title: 'Role: Both (host and join)', sub: S.role === 'both' ? 'Active' : 'Switch', run: () => api('role', { role: 'both' }).then(() => refresh(true)) },
        { icon: 'server', title: 'Role: Host only', sub: S.role === 'host' ? 'Active' : 'Switch', run: () => api('role', { role: 'host' }).then(() => refresh(true)) },
        { icon: 'devices', title: 'Role: Join only', sub: S.role === 'client' ? 'Active' : 'Switch', run: () => api('role', { role: 'client' }).then(() => refresh(true)) },
        { icon: 'settings', title: 'Settings', sub: '⌘,', run: () => go('/settings') },
      ].filter(Boolean);
      let filtered = entries;
      let idx = 0;
      const draw = () => {
        const q = search.value.trim().toLowerCase();
        filtered = entries.filter((e) => !q || e.title.toLowerCase().includes(q) || e.sub.toLowerCase().includes(q));
        idx = Math.min(idx, Math.max(0, filtered.length - 1));
        ul.replaceChildren(...filtered.map((item, i) =>
          h('li', {}, h('button', {
            type: 'button', class: 'palette-item', 'aria-selected': String(i === idx),
            onclick: () => { api2.close(); item.run(); },
          }, icon(item.icon, 'icon sm'), h('span', { style: 'font-weight:600', text: item.title }), h('span', { class: 'sub', text: item.sub })))));
      };
      search.addEventListener('input', () => { idx = 0; draw(); });
      search.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowDown') { e.preventDefault(); idx = (idx + 1) % Math.max(1, filtered.length); draw(); }
        else if (e.key === 'ArrowUp') { e.preventDefault(); idx = (idx - 1 + Math.max(1, filtered.length)) % Math.max(1, filtered.length); draw(); }
        else if (e.key === 'Enter' && filtered[idx]) { e.preventDefault(); const pick = filtered[idx]; api2.close(); pick.run(); }
      });
      draw();
      append(box, [search, ul]);
    }, { wide: true, label: 'Search' });
  }

  document.addEventListener('keydown', (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      if (!dialogStack.length) openPalette();
    }
  });

  // ----- Onboarding -----
  let onboardingShown = false;
  function renderOnboarding() {
    if (onboardingShown) return;
    onboardingShown = true;
    let mode = 'invite';
    let role = 'both';
    const name = h('input', { class: 'input', id: 'ob-name', value: S.me.name, maxlength: '64', autocomplete: 'off' });
    const space = h('input', { type: 'checkbox' });
    const roleSeg = h('div', { class: 'segmented', role: 'group', 'aria-label': 'What this device does' });
    const roleDesc = h('span', { class: 'hint' });
    const drawRole = () => {
      roleDesc.textContent = ROLE_TEXT[role].desc;
      roleSeg.replaceChildren(...['both', 'host', 'client'].map((r) =>
        h('button', { type: 'button', 'aria-pressed': String(role === r), onclick: () => { role = r; drawRole(); } }, ROLE_TEXT[r].sub)));
    };
    drawRole();
    const choices = h('div', { class: 'choices', role: 'radiogroup', 'aria-label': 'How people join' },
      ['invite', 'link'].map((value) => {
        const input = h('input', { type: 'radio', name: 'ob-mode', value, checked: value === mode, onchange: () => { mode = value; } });
        return h('label', { class: 'choice' }, input, h('div', {},
          h('div', { class: 'title' }, MODE_TEXT[value].title, MODE_TEXT[value].badge ? h('span', { class: 'chip ok', text: MODE_TEXT[value].badge }) : null),
          h('div', { class: 'desc', text: MODE_TEXT[value].desc })));
      }));
    const start = button('Get started', { kind: 'primary', size: 'lg' });
    const overlay = h('div', { class: 'onboard', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Welcome' },
      h('div', { class: 'onboard-card' },
        h('div', { class: 'onboard-hero' },
          h('img', { class: 'mark', src: 'logo.png', alt: 'AutoYou Connect', width: '64', height: '64' }),
          illustrationHero()),
        h('h1', { text: 'Connect your devices privately' }),
        h('p', { class: 'muted', text: 'Chat, call, send files and use your AutoYou server from your other devices. Everything sent between them is encrypted.' }),
        h('div', { class: 'field' }, h('label', { for: 'ob-name', text: 'Name this device' }), name),
        h('div', { class: 'field' }, h('span', { class: 'label', text: 'What should this device do?' }), roleSeg, roleDesc),
        h('div', { class: 'section', style: 'margin-top:18px' }, h('h2', { text: 'How should other devices join this one?' }), choices),
        h('label', { class: 'toggle', style: 'margin-top:12px' }, space, h('span', {},
          h('span', { class: 'title', text: 'Make this computer a space' }),
          h('span', { class: 'desc', style: 'display:block', text: 'Everyone who joins sees who is online and shares one group chat, with files.' }))),
        h('div', { class: 'btn-row', style: 'margin-top:22px' }, start)));
    start.onclick = () => busy(start, async () => {
      try {
        if (mode !== S.sharing.mode) await api('security', { mode });
        if (space.checked) await api('space', { enabled: true });
        S = await api('onboard', { name: name.value, role });
        overlay.remove();
        render();
        if (queuedJoin !== null) { const link = queuedJoin; queuedJoin = null; openJoin(link); }
        else toast('Ready. ' + connectionHint());
      } catch (error) { toast(error.message, { error: true }); }
    });
    document.body.append(overlay);
    setTimeout(() => name.focus(), 50);
  }

  // ----- Home -----
  function renderHome(main) {
    const items = connections();
    const sharing = MODE_TEXT[S.sharing.mode] || MODE_TEXT.invite;
    const roleInfo = ROLE_TEXT[S.role || 'both'] || ROLE_TEXT.both;
    const statusDesc = S.role === 'client' ? ROLE_TEXT.client.desc : (sharing.status + (S.sharing.space ? ', and meet in your space.' : '.'));
    const page = h('div', { class: 'page' });
    const papSummary = { ...S.pap, shared_agents_count: (S.pap?.shared_agents_count || 0) + (S.personal_agents?.shared || 0) };
    const pendingPapBanner = Number(papSummary.pending_approvals_count || 0) > 0
      ? h('div', { class: 'banner danger' },
        h('div', { class: 'body' },
          h('strong', { text: `${plural(Number(papSummary.pending_approvals_count), 'agent request')} waiting for your approval. ` }),
          'Nothing runs until you allow it.'),
        button('Review requests', { kind: 'primary', size: 'sm', onclick: () => { agentsTab = 'approvals'; go('/agents'); } }))
      : null;
    append(page, [
      h('div', { class: 'page-head' },
        h('div', {},
          h('div', { style: 'display:flex;align-items:center;gap:10px;flex-wrap:wrap' },
            h('h1', { text: S.me.name }),
            h('span', { class: 'chip ok', text: roleInfo.sub }),
            papSummary.enabled && papSummary.shared_agents_count ? h('span', { class: 'chip signal', text: plural(papSummary.shared_agents_count, 'agent') + ' shared' }) : null),
          h('p', { class: 'muted', text: statusDesc }))),
      pendingPapBanner,
      h('div', { class: 'actions' },
        button('Auto Pair', { kind: 'primary', size: 'lg', iconName: 'link', onclick: () => go('/pairing') }),
        S.role === 'client' ? null : button('Invite someone', { size: 'lg', iconName: 'link', onclick: openInvite }),
        S.role === 'host' ? null : button('Join a device or server', { kind: S.role === 'client' ? 'primary' : '', size: 'lg', iconName: 'join', onclick: () => openJoin() }),
        button('Personal Agents', { kind: 'ghost', size: 'lg', iconName: 'agent', onclick: () => go('/agents') }),
        S.role === 'client' ? null : button('Share an app', { kind: 'ghost', size: 'lg', iconName: 'apps', onclick: () => { shareFocus = true; go('/sharing'); } })),
      connectionMap(),
      activeTunnelsSection(),
      h('div', { class: S.role === 'client' && !S.personal_agents?.shared ? 'section' : 'columns section' },
        h('div', {}, h('h2', { text: 'Connections' }),
          h('p', { class: 'muted', style: 'margin-bottom:12px', text: 'Devices, spaces and servers you connect with.' }),
          connectionList(items)),
        S.role === 'client' && !S.personal_agents?.shared ? null : h('div', {}, h('h2', { text: 'Shared from this device' }),
          h('p', { class: 'muted', style: 'margin-bottom:12px', text: 'Apps and agents your devices can open.' }),
          appList())),
    ]);
    main.append(page);
  }

  function activeTunnelsSection() {
    const forwards = S.forwards || [];
    if (!forwards.length) return null;
    const list = h('ul', { class: 'list' });
    for (const f of forwards) {
      const server = f.kind === 'sctp-proxy';
      const internet = !server && isInternet(f.service);
      const host = f.host_name || (server ? 'AutoYou server' : 'the other device');
      list.append(h('li', { class: 'row' },
        h('span', { class: 'avatar sm', style: 'background:' + hue(f.service) }, icon(server && looksLikeServer(findConnection(f.conversation)) ? 'server' : 'globe', 'icon sm')),
        h('div', { class: 'body' },
          h('div', { class: 'title', text: server ? host + ' in your browser' : internet ? 'Internet through ' + host : f.service + ' on ' + host }),
          h('div', { class: 'meta', text: 'Address on this computer: ' + localAddress(f.url) })),
        h('div', { class: 'btn-row' },
          f.token ? button('Copy access key', { size: 'sm', iconName: 'copy', title: ACCESS_KEY_HINT, onclick: () => copy(f.token, 'Access key') }) : null,
          internet
            ? button('Show how', { kind: 'primary', size: 'sm', iconName: 'globe', onclick: () => showInternetSetup(host, f.url) })
            : button('Open', { kind: 'primary', size: 'sm', iconName: 'open', onclick: () => openUrl(f.url) }))));
    }
    return h('section', { class: 'section' },
      h('h2', { text: 'Ready to open' }),
      h('p', { class: 'muted', text: 'Pages and apps from your other devices. They reach you through an encrypted connection.' }),
      list);
  }

  /** How to browse through another device. The browser's own setting is called a proxy, so this names it once. */
  function showInternetSetup(name, url) {
    const address = localAddress(url);
    dialog((box, api2) => append(box, [dialogHead('Browse through ' + name, null, api2),
      h('p', { class: 'muted', text: 'In your browser or system network settings, find Proxy and enter this address for both HTTP and HTTPS. Websites then load through ' + name + '. To stop, turn Proxy off there.' }),
      h('div', { class: 'input-row', style: 'margin-top:12px' }, h('input', { class: 'input', readonly: true, value: address, 'aria-label': 'Address to enter' }), button('Copy', { iconName: 'copy', onclick: () => copy(address, 'Address') })),
      h('div', { class: 'dialog-foot' }, button('Done', { kind: 'primary', onclick: () => api2.close() }))]), { label: 'Browse through ' + name });
  }

  function connectionList(items) {
    const list = h('ul', { class: 'list' });
    if (!items.length) {
      list.append(h('li', { class: 'list-empty' }, connectionHint()));
      return list;
    }
    for (const c of items) {
      const others = c.members.length - 1;
      const meta = c.kind === 'my-space' ? (others <= 0 ? 'Nobody else here yet' : others === 1 ? '1 other person online' : others + ' others online')
        : [c.kind === 'visitor' ? 'Connected to you' : statusText(c) || c.status, transportText(c.transport), c.rtt != null ? delayText(c.rtt) : null].filter(Boolean).join(' · ');
      list.append(h('li', { class: 'row clickable', tabindex: '0', role: 'link', onclick: () => go('/c/' + encodeURIComponent(c.id)), onkeydown: (e) => { if (e.key === 'Enter') go('/c/' + encodeURIComponent(c.id)); } },
        avatar(c.name, c.key, { status: c.status, server: looksLikeServer(c) }),
        h('div', { class: 'body' },
          h('div', { class: 'title' }, c.name, isPeerLink(c) ? h('span', { class: 'chip signal', text: 'Peer Link' }) : c.server ? h('span', { class: 'chip signal', text: 'AutoYou server' }) : null),
          h('div', { class: 'meta', text: meta })),
        unread[c.id] ? h('span', { class: 'badge', text: String(unread[c.id]) }) : null));
    }
    return list;
  }

  function appList() {
    const list = h('ul', { class: 'list' });
    if (S.personal_agents?.shared) {
      list.append(h('li', { class: 'row' }, icon('agent'),
        h('div', { class: 'body' }, h('strong', { text: plural(S.personal_agents.shared, 'personal agent') }),
          h('div', { class: 'meta', text: S.personal_agents.waiting ? plural(S.personal_agents.waiting, 'conversation') + ' waiting for you' : 'Available to selected devices' })),
        button('Manage', { size: 'sm', onclick: () => { agentsTab = 'shares'; go('/agents'); } })));
    }
    if (S.role === 'client') return list;
    if (!S.apps.length && !list.childElementCount) {
      list.append(h('li', { class: 'list-empty' }, 'Nothing shared yet. ',
        h('a', { href: '#/sharing', onclick: () => { shareFocus = true; } }, 'Share an app')));
      return list;
    }
    for (const app of S.apps) {
      list.append(h('li', { class: 'row' }, h('span', { class: 'avatar sm', style: 'background:' + hue(app.name) }, icon(app.kind === 'proxy' ? 'globe' : 'apps', 'icon sm')),
        h('div', { class: 'body' }, h('div', { class: 'title', text: app.kind === 'proxy' ? 'Internet access' : app.name }),
          h('div', { class: 'meta', text: app.kind === 'proxy' ? 'Devices you allow can browse through this one' : targetText(app.target) }))));
    }
    return list;
  }

  /** Interactive Constellation Map + Live Telemetry Inspector. */
  function connectionMap() {
    const visitors = S.visitors.slice(0, 5).map((v) => ({
      id: hostsSpace() ? MY_SPACE : v.id, name: v.name || 'Device ' + v.short_id, key: v.id,
      status: 'online', transport: v.transport, rtt: v.rtt_ms, kind: 'visitor', apps: [], session: v.session, server: false,
    }));
    const joined = connections().filter((c) => c.kind === 'joined').slice(0, 5);
    // Each device needs 84 for its circle, name and status.
    const width = 800; const height = Math.max(264, 110 + (Math.max(visitors.length, joined.length) - 1) * 84);
    const cx = width / 2; const cy = height / 2;
    const svg = s('svg', { viewBox: `0 0 ${width} ${height}`, role: 'img', 'aria-label': 'Map of your connections' });
    const place = (items, x) => items.map((c, i) => ({ c, x, y: items.length === 1 ? cy : 48 + i * ((height - 110) / (items.length - 1)) }));
    const nodes = [...place(visitors, 124), ...place(joined, width - 124)];

    // Ambient orbital rings around central node
    svg.append(
      s('circle', { cx, cy, r: 52, fill: 'none', stroke: 'var(--primary)', 'stroke-opacity': '0.16', 'stroke-width': '1.5' }),
      s('circle', { cx, cy, r: 88, fill: 'none', stroke: 'var(--line-strong)', 'stroke-opacity': '0.45', 'stroke-dasharray': '4 7' })
    );
    if (!nodes.length) {
      svg.append(s('circle', { cx, cy, r: 126, fill: 'none', stroke: 'var(--line-strong)', 'stroke-opacity': '0.28', 'stroke-dasharray': '3 8' }));
    }

    const activeConvs = new Set([...transfersById.values()].filter((t) => t.status === 'sending' || t.status === 'receiving').map((t) => t.conversation));
    if (selectedMapNode && !nodes.some((n) => n.c.id === selectedMapNode)) {
      selectedMapNode = nodes[0] ? nodes[0].c.id : null;
    } else if (!selectedMapNode && nodes.length) {
      selectedMapNode = nodes[0].c.id;
    }

    nodes.forEach(({ c, x, y }, i) => {
      const id = 'thread-' + i;
      const bend = (x < cx ? 1 : -1) * 96;
      const d = `M ${cx} ${cy} C ${cx - bend} ${cy}, ${x + bend} ${y}, ${x} ${y}`;
      const live = c.status === 'online';
      const isSel = selectedMapNode === c.id;
      const transferring = activeConvs.has(c.id);
      svg.append(s('path', { id, d, class: 'thread' + (live ? ' live' : '') + (isSel ? ' selected' : '') }));
      if (live) {
        svg.append(s('circle', { r: transferring ? 5.2 : 4, class: 'pulse' + (transferring ? ' fast' : '') },
          s('animateMotion', { dur: (transferring ? 0.95 : (2.1 + i * 0.28)) + 's', repeatCount: 'indefinite', keyPoints: x < cx ? '1;0' : '0;1', keyTimes: '0;1', calcMode: 'linear' },
            s('mpath', { href: '#' + id }))));
        if (transferring) {
          svg.append(s('circle', { r: 4, class: 'pulse' },
            s('animateMotion', { dur: '1.1s', begin: '0.45s', repeatCount: 'indefinite', keyPoints: x < cx ? '0;1' : '1;0', keyTimes: '0;1', calcMode: 'linear' },
              s('mpath', { href: '#' + id }))));
        }
      }
    });

    if (visitors.length) svg.append(s('text', { x: 124, y: 20, 'text-anchor': 'middle', class: 'side-label' }, 'Connected to you'));
    if (joined.length) svg.append(s('text', { x: width - 124, y: 20, 'text-anchor': 'middle', class: 'side-label' }, 'You joined'));

    nodes.forEach(({ c, x, y }) => {
      // The map has little room, so it leaves out how the device connected. The list below says it.
      const name = c.name.replace(/ \((Telegram Link|Local Pair|Auto Pair|Cloud Pair|Bluetooth Pair|Peer Link)\)$/, '');
      const label = name.length > 18 ? name.slice(0, 17) + '…' : name;
      const sub = c.rtt != null ? delayText(c.rtt) : (statusText(c) || '');
      const g = s('g', {
        class: 'node' + (selectedMapNode === c.id ? ' selected' : ''),
        tabindex: '0', role: 'button',
        'aria-label': `${c.name}, ${statusText(c) || c.status}`,
        onmouseenter: () => { if (selectedMapNode !== c.id) { selectedMapNode = c.id; render(); } },
        onclick: () => go('/c/' + encodeURIComponent(c.id)),
        onkeydown: (e) => { if (e.key === 'Enter') go('/c/' + encodeURIComponent(c.id)); },
      },
      s('circle', { cx: x, cy: y, r: 23, fill: hue(c.key || c.name), class: 'ring', stroke: 'var(--surface)', 'stroke-width': 3 }),
      looksLikeServer(c)
        ? s('svg', { x: x - 10, y: y - 10, width: 20, height: 20, class: 'icon', style: 'color:#fff', 'aria-hidden': 'true' }, s('use', { href: '#i-server' }))
        : s('text', { x, y: y + 5, 'text-anchor': 'middle', fill: '#fff', style: 'font:700 13px var(--font-display)' }, initials(c.name)),
      s('text', { x, y: y + 39, 'text-anchor': 'middle', class: 'node-label' }, label),
      sub ? s('text', { x, y: y + 53, 'text-anchor': 'middle', class: 'node-meta' }, sub) : null);
      svg.append(g);
    });

    svg.append(s('g', { class: 'me' },
      s('circle', { cx, cy, r: 35, class: 'core' }),
      s('text', { x: cx, y: cy + 5, 'text-anchor': 'middle', class: 'initials' }, initials(S.me.name)),
      s('text', { x: cx, y: cy + 55, 'text-anchor': 'middle', class: 'node-label' }, `${S.me.name} · ${(ROLE_TEXT[S.role] || ROLE_TEXT.both).short}`)));

    const selectedObj = nodes.find((n) => n.c.id === selectedMapNode)?.c;
    const inspector = selectedObj
      ? h('div', { class: 'map-inspector' },
        h('div', { style: 'display:flex;align-items:center;gap:10px;flex-wrap:wrap' },
          avatar(selectedObj.name, selectedObj.key, { size: 'sm', status: selectedObj.status, server: looksLikeServer(selectedObj) }),
          h('strong', { text: selectedObj.name }),
          selectedObj.transport ? h('span', { class: 'chip signal', text: transportText(selectedObj.transport) }) : null,
          selectedObj.rtt != null ? h('span', { class: 'chip ok', text: delayText(selectedObj.rtt) }) : null),
        h('div', { class: 'btn-row' },
          button('Open chat', { kind: 'primary', size: 'sm', iconName: 'chat', onclick: () => go('/c/' + encodeURIComponent(selectedObj.id)) }),
          selectedObj.server && selectedObj.status === 'online'
            ? button('Open in browser', { size: 'sm', iconName: 'globe', title: pagesHint(selectedObj), onclick: async () => {
              try { const { url } = await api('open-app', { conversation: selectedObj.id, app: 'web-workspace' }); await openUrl(url); }
              catch (e) { toast(e.message, { error: true }); }
            } }) : null,
          selectedObj.session && !looksLikeServer(selectedObj) ? button('', { size: 'sm', iconName: 'phone', title: 'Voice call', onclick: () => startCall(selectedObj, false) }) : null))
      : h('p', { class: 'subtle', style: 'text-align:center;padding:0 16px 16px', text: 'Your connections will appear here.' });

    return h('div', { class: 'map' }, svg, inspector);
  }

  // ----- Conversation -----
  function renderConvo(main, previous) {
    const c = findConnection(route.id);
    if (!c) {
      main.append(h('div', { class: 'page' }, h('div', { class: 'empty' },
        h('h2', { text: 'This connection is not available' }),
        h('p', { text: 'It may have disconnected or been removed.' }),
        button('Back to Home', { kind: 'primary', onclick: () => go('/home') }))));
      return;
    }
    if (route.focusComposer !== c.id) {
      route.focusComposer = c.id;
      setTimeout(() => {
        const input = document.querySelector('.composer textarea');
        if (route.id === c.id && document.activeElement === document.body && input && !input.disabled && !dialogStack.length) {
          input.focus({ preventScroll: true });
        }
      }, 40);
    }
    unread[c.id] = 0;
    renderNav();
    const statusLine = c.status === 'online'
      ? [c.kind === 'visitor' ? 'Connected to you' : 'Online', transportText(c.transport), c.rtt != null ? delayText(c.rtt) : null].filter(Boolean).join(' · ')
      : statusText(c) || c.status;
    // AutoYou servers take voice messages, not live calls, from Connect: its
    // link to a server carries data only.
    const offersCall = c.kind !== 'my-space' && !looksLikeServer(c);
    const canCall = Boolean(c.session) && offersCall;
    const convTransfers = [...transfersById.values()].filter((t) => t.conversation === c.id);
    const tabs = [
      ['chat', 'Chat', 'chat'],
      ['files', 'Files' + (convTransfers.length ? ` (${convTransfers.length})` : ''), 'paperclip'],
    ];
    if (c.kind === 'joined' && (c.server || c.apps.length || !isPeerLink(c))) {
      tabs.push(['apps', (looksLikeServer(c) ? 'Web pages' : 'Apps') + (c.apps.length ? ` (${c.apps.length})` : ''), looksLikeServer(c) ? 'globe' : 'apps']);
    }
    if (c.space) tabs.push(['people', 'People' + (c.members.length ? ` (${c.members.length})` : ''), 'users']);
    if (!tabs.some((t) => t[0] === route.tab)) route.tab = 'chat';

    const view = h('section', { class: 'convo', 'aria-label': c.name });
    append(view, [
      h('header', { class: 'convo-head' },
        avatar(c.name, c.key, { status: c.status, server: looksLikeServer(c) }),
        h('div', { class: 'body' },
          h('h1', {}, c.name, isPeerLink(c) ? h('span', { class: 'chip signal', text: 'Peer Link' }) : c.server ? h('span', { class: 'chip signal', text: 'AutoYou server' }) : null),
          h('div', { class: 'subtle', text: statusLine })),
        h('div', { class: 'btn-row' },
          c.server && c.status === 'online' ? button('Open in browser', { size: 'sm', kind: 'primary', iconName: 'globe', title: pagesHint(c), onclick: async () => {
            try { const { url } = await api('open-app', { conversation: c.id, app: 'web-workspace' }); await openUrl(url); }
            catch (e) { toast(e.message, { error: true }); }
          } }) : null,
          desktopSharing && c.session && c.status === 'online' && !c.space && !c.server && !c.peer_link && !isPeerLink(c)
            ? button('', { iconName: 'screen', title: 'Share desktop', onclick: () => desktopSharing.offer(c) }) : null,
          offersCall ? button('', { iconName: 'phone', title: canCall ? 'Voice call' : 'Connect to call', disabled: !canCall, onclick: () => startCall(c, false) }) : null,
          offersCall ? button('', { iconName: 'video', title: canCall ? 'Video call' : 'Connect to call', disabled: !canCall, onclick: () => startCall(c, true) }) : null,
          moreMenu(c))),
      h('div', { class: 'tabs', role: 'tablist' }, tabs.map(([id, label, iconName]) =>
        h('button', { class: 'tab', role: 'tab', 'aria-selected': String(route.tab === id), onclick: () => { route.tab = id; render(); } }, icon(iconName, 'icon sm'), label))),
    ]);
    if (previous) {
      const shell = previous.parentElement;
      const header = view.querySelector('.convo-head');
      const tabs = view.querySelector('.tabs');
      const oldHeader = shell.querySelector('.convo-head');
      const oldTabs = shell.querySelector('.tabs');
      if (!oldHeader.isEqualNode(header) || shell.dataset.session !== String(c.session)) oldHeader.replaceWith(header);
      shell.dataset.session = String(c.session);
      if (!oldTabs.isEqualNode(tabs)) oldTabs.replaceWith(tabs);
      if (previous.dataset.connectionStatus !== c.status || !previous.querySelector('.banner input:focus')) {
        previous.dataset.connectionStatus = c.status;
        const banner = document.createDocumentFragment();
        statusBanner(c, banner);
        previous.querySelector('.banner')?.remove();
        previous.prepend(banner);
      }
      renderMessages(c, previous);
      const old = shell.querySelector('.composer-wrap');
      const fresh = composer(c);
      const input = old.querySelector('textarea');
      const next = fresh.querySelector('textarea');
      if (input && next && input.disabled === next.disabled) {
        if (input.value !== next.value) input.value = next.value;
        input.placeholder = next.placeholder;
        old.querySelector('.staging-bar')?.remove();
        const bar = fresh.querySelector('.staging-bar');
        if (bar) old.prepend(bar);
      } else if (input || next) old.replaceWith(fresh);
      return;
    }
    view.dataset.session = String(c.session);
    const body = h('div', { class: 'convo-body', id: 'convo-body', 'data-id': c.id, 'data-tab': route.tab });
    body.dataset.connectionStatus = c.status;
    statusBanner(c, body);
    if (route.tab === 'files') renderFilesTab(c, body);
    else if (route.tab === 'apps') renderApps(c, body);
    else if (route.tab === 'people') renderPeople(c, body);
    else renderMessages(c, body);
    view.append(body);
    if (route.tab === 'chat') view.append(composer(c)); else view.append(h('div'));
    main.append(view);
  }

  function statusBanner(c, body) {
    if (c.kind !== 'joined' || c.status === 'online') return;
    // Only a server joined with an invite or its web address can take a code here.
    const paired = ['telegram_link', 'local_pair', 'auto_pair', 'cloud_pair', 'bluetooth_pair', 'peer_link'].includes(c.pairing_mode);
    if ((c.server || isPeerLink(c)) && c.status !== 'connecting' && (paired || !/^https?:/i.test(c.server_url || ''))) {
      body.append(h('div', { class: 'banner' },
        h('div', { class: 'body' }, h('strong', { text: c.name + ' is disconnected. ' }), 'Connect to it again from Ways to connect.'),
        button('Ways to connect', { kind: 'primary', size: 'sm', onclick: () => go('/pairing') }),
        button('Remove', { kind: 'danger', size: 'sm', onclick: () => leave(c) })));
      return;
    }
    if (c.server && c.status !== 'connecting') {
      const code = h('input', { class: 'input', placeholder: 'Code', style: 'max-width:200px', 'aria-label': 'Pairing code or 6-digit code' });
      const pw = h('input', { class: 'input', type: 'password', placeholder: 'Password (if any)', style: 'max-width:210px', 'aria-label': 'Password of the server, if it has one' });
      const btn = button('Reconnect', { kind: 'primary', size: 'sm' });
      btn.onclick = () => busy(btn, async () => {
        try { await api('reconnect', { id: c.id, password: pw.value, code: code.value }); refresh(true); }
        catch (e) { if (e.code !== 'cancelled') toast(e.message, { error: true }); }
      });
      body.append(h('div', { class: 'banner' },
        h('div', { class: 'body' }, h('strong', { text: 'This AutoYou server is disconnected. ' }), (c.status === 'needs_invite' && c.error) || 'To reconnect, get a new pairing code from the server, or enter the 6-digit code from your authenticator app.'),
        h('div', { class: 'input-row' }, code, pw, btn)));
      return;
    }
    if (c.status === 'needs_password') {
      const password = h('input', { class: 'input', type: 'password', placeholder: 'Password', autocomplete: 'off', 'aria-label': 'Password' });
      const code = h('input', { class: 'input', inputmode: 'numeric', placeholder: '6-digit code', style: 'max-width:140px', 'aria-label': '6-digit code from the authenticator app', autocomplete: 'one-time-code' });
      const go2 = button('Reconnect', { kind: 'primary' });
      go2.onclick = () => busy(go2, async () => {
        try { await api('reconnect', { id: c.id, password: password.value, code: code.value }); refresh(); }
        catch (error) { if (error.code !== 'cancelled') toast(error.message, { error: true }); }
      });
      body.append(h('div', { class: 'banner' }, h('div', { class: 'body' }, h('strong', { text: 'This device asks for its password each time you connect. ' }), c.error || ''), h('div', { class: 'input-row', style: 'flex:2' }, password, code, go2)));
      return;
    }
    if (c.status === 'needs_invite') {
      body.append(h('div', { class: 'banner danger' }, h('div', { class: 'body' }, h('strong', { text: 'You need a new invite. ' }), 'Ask the owner of that device for a new invite link, then join again.'),
        button('Join with a link', { onclick: () => openJoin() }), button('Remove', { kind: 'danger', onclick: () => leave(c) })));
      return;
    }
    const paused = c.status === 'paused';
    const connecting = c.status === 'connecting';
    const text = paused ? 'You disconnected from this device.' : connecting ? 'Connecting…' : 'Offline. Reconnecting automatically.';
    const action = (label, command, kind) => {
      const btn = button(label, { kind, size: 'sm' });
      btn.onclick = () => busy(btn, async () => {
        try { await api(command, { id: c.id }); }
        catch (error) { if (error.code !== 'cancelled') toast(error.message, { error: true }); }
        finally { refresh(true); }
      });
      return btn;
    };
    body.append(h('div', { class: 'banner' }, h('div', { class: 'body', text }),
      !paused && action('Stop reconnecting', 'disconnect', ''),
      !connecting && action(paused ? 'Connect' : 'Reconnect now', 'reconnect', 'primary')));
  }

  function moreMenu(c) {
    const items = [];
    if (c.kind === 'joined') {
      if (!isPeerLink(c) || isUp(c)) items.push([c.status === 'paused' ? 'Connect' : 'Disconnect', () => (c.status === 'paused' ? api('reconnect', { id: c.id }) : api('disconnect', { id: c.id })).then(() => refresh(true))]);
      // A Peer Link device has no address or ID that would help anyone.
      if (!isPeerLink(c)) items.push([c.server ? 'Copy server address' : 'Copy device ID', () => copy(c.server ? (c.server_url || c.id) : c.id, c.server ? 'Server address' : 'Device ID')]);
      items.push(['Leave and forget', () => leave(c), true]);
    } else if (c.kind === 'visitor') {
      // Only devices that used an invite link are kept in Devices.
      const paired = c.id.startsWith('sctp:');
      items.push(['Disconnect', () => api('close-visitor', { id: c.id }).then(() => {
        if (c.peer_link) toast('Disconnected. It needs a new Peer Link invitation to connect again.');
        else if (paired) toast('Disconnected. To keep it from connecting again, change the password under Ways to connect.');
        return refresh(true);
      })]);
      if (!paired) {
        items.push(['Permissions', () => go('/devices')]);
        items.push(['Remove device', () => removeDevice({ id: c.id, name: c.name }), true]);
      }
    } else {
      items.push(['Space settings', () => go('/sharing')]);
    }
    const trigger = button('', { iconName: 'more', title: 'More' });
    trigger.setAttribute('aria-haspopup', 'menu');
    trigger.onclick = () => {
      dialog((box, api2) => {
        append(box, [dialogHead(c.name, null, api2), h('div', { class: 'choices', role: 'menu' }, items.map(([label, action, danger]) =>
          button(label, { kind: danger ? 'danger' : '', onclick: async () => { api2.close(); try { await action(); } catch (error) { toast(error.message, { error: true }); } } })))]);
      }, { label: 'More actions' });
    };
    return trigger;
  }

  async function leave(c) {
    if (await confirmDialog({ title: 'Leave ' + c.name + '?', body: 'This device disconnects and forgets ' + c.name + '. You will need a new ' + (isPeerLink(c) ? 'Peer Link invitation to connect' : 'invite to join') + ' again.', confirm: 'Leave', danger: true })) {
      try { await api('leave', { id: c.id }); toast('Left ' + c.name); go('/home'); refresh(true); }
      catch (error) { toast(error.message, { error: true }); }
    }
  }

  async function loadMessages(id) {
    if (loading.has(id)) return;
    loading.add(id);
    try {
      const [msgs, txs] = await Promise.all([api('messages', { conversation: id }), api('transfers', { conversation: id })]);
      messages[id] = msgs;
      for (const t of (txs || [])) transfersById.set(t.id, t);
    } catch {
      if (!Array.isArray(messages[id])) messages[id] = [];
    }
    loading.delete(id);
    if (route.name === 'convo' && route.id === id) render();
  }

  function renderMessages(c, body) {
    if (!Array.isArray(messages[c.id])) loadMessages(c.id);
    const list = messages[c.id] || [];
    const activePreviews = [...previews].filter(([, preview]) => preview.id === c.id);
    if (!list.length && !activePreviews.length) {
      body.querySelector('.messages')?.remove();
      if (body.querySelector('.empty')) return;
      body.append(h('div', { class: 'empty' },
        illustrationEmptyChat(),
        h('h2', { text: c.status === 'online' ? 'Start chatting or drop a file' : 'No messages yet' }),
        h('p', { text: c.space ? 'Messages, voice notes, images, and files go to everyone in the space.' : `End-to-end encrypted chat, voice notes and files with ${c.name}.` })));
      return;
    }
    body.querySelector('.empty')?.remove();
    const wrap = body.querySelector('.messages') || h('div', { class: 'messages', role: 'log', 'aria-live': 'polite' });
    // Keep unchanged rows, including playback, open previews, and action menus.
    const rows = new Map(Array.from(wrap.children, el => [el.dataset.key, el]));
    const nextRows = [];
    let last = 0;
    for (const m of list) {
      if (m.at_ms - last > 10 * 60 * 1000) {
        const key = 'time:' + m.id;
        nextRows.push(rows.get(key) || h('div', { class: 'msg-time', 'data-key': key, text: clock(m.at_ms) }));
      }
      last = m.at_ms;
      const key = 'message:' + m.id;
      const item = rows.get(key);
      const latest = m.attachment && (transfersById.get(m.attachment.id) || m.attachment);
      const transferState = latest && JSON.stringify(latest);
      if (item && item.sourceMessage === m && item.transferState === transferState) {
        nextRows.push(item);
        continue;
      }
      const senderLabel = m.assistant ? m.assistant + ' / AI' : m.mine ? 'You' : (m.from_name || c.name || 'Other device');
      const bubble = h('div', { class: 'msg' + (m.mine ? ' mine' : ''), title: clock(m.at_ms) });
      const head = h('div', { class: 'msg-head' },
        h('span', { class: 'who', text: senderLabel }),
        h('span', { class: 'msg-meta', text: clock(m.at_ms) }));
      if (m.text?.trim()) head.append(AutoYouRich.actions(m.text));
      bubble.append(head);
      bubble.dataset.key = key;
      bubble.sourceMessage = m;
      bubble.transferState = transferState;
      if (latest) bubble.append(renderAttachment(latest));
      if (m.text?.trim()) {
        bubble.classList.toggle('reading', !m.mine && (m.text.length > 180 || m.text.includes('\n')));
        const rich = AutoYouRich.render(m.text);
        if (c.server && c.proxy_url) {
          for (const a of rich.querySelectorAll('a[href]')) {
            if (a.hasAttribute('data-rich')) continue;
            const rewritten = rewriteServerProxyUrl(a.getAttribute('href'), c);
            if (rewritten) {
              a.href = rewritten;
              a.addEventListener('click', (ev) => {
                ev.preventDefault();
                openUrl(rewritten);
              });
            }
          }
        }
        bubble.append(rich);
      }
      nextRows.push(bubble);
    }
    for (const [key, preview] of activePreviews) {
      const row = rows.get(key);
      nextRows.push(row && row.previewText === preview.text ? row : previewRow(key, preview.text));
    }
    const keep = new Set(nextRows);
    for (const child of Array.from(wrap.children)) if (!keep.has(child)) child.remove();
    let cursor = wrap.firstChild;
    for (const row of nextRows) {
      if (row !== cursor) wrap.insertBefore(row, cursor);
      cursor = row.nextSibling;
    }
    if (!wrap.isConnected) body.append(wrap);
  }

  function openLightbox(src, title) {
    dialog((box, api2) => {
      append(box, [
        dialogHead(title || 'Image', null, api2),
        h('img', { class: 'lightbox-img', src, alt: title || '' }),
      ]);
    }, { wide: true, label: title || 'Image preview' });
  }

  function renderAudioPlayer(att) {
    const src = fileUrl(att.id, false);
    const audio = new Audio(src);
    audio.preload = 'metadata';
    const playBtn = h('button', { type: 'button', class: 'play-circle', 'aria-label': 'Play' }, icon('play', 'icon sm'));
    const slider = h('input', { type: 'range', min: '0', max: '1000', value: '0', 'aria-label': 'Seek audio' });
    const timeEl = h('span', { style: 'font-size:11.5px;font-variant-numeric:tabular-nums', text: att.duration_ms ? formatDuration(att.duration_ms / 1000) : '00:00' });
    const speedBtn = h('button', { type: 'button', class: 'att-mini-btn', text: '1×', title: 'Playback speed' });
    const speeds = [1, 1.5, 2];
    let spIdx = 0;

    playBtn.onclick = () => {
      if (audio.paused) audio.play().catch(() => {});
      else audio.pause();
    };
    audio.onplay = () => playBtn.replaceChildren(icon('pause', 'icon sm'));
    audio.onpause = () => playBtn.replaceChildren(icon('play', 'icon sm'));
    audio.onended = () => { playBtn.replaceChildren(icon('play', 'icon sm')); slider.value = '0'; };
    audio.ontimeupdate = () => {
      if (audio.duration && Number.isFinite(audio.duration)) {
        slider.value = String(Math.round((audio.currentTime / audio.duration) * 1000));
        timeEl.textContent = formatDuration(audio.currentTime);
      }
    };
    audio.onloadedmetadata = () => {
      if (audio.duration && Number.isFinite(audio.duration)) timeEl.textContent = formatDuration(audio.duration);
    };
    slider.oninput = () => {
      if (audio.duration && Number.isFinite(audio.duration)) {
        audio.currentTime = (Number(slider.value) / 1000) * audio.duration;
      }
    };
    speedBtn.onclick = () => {
      spIdx = (spIdx + 1) % speeds.length;
      audio.playbackRate = speeds[spIdx];
      speedBtn.textContent = speeds[spIdx] + '×';
    };

    audio.hidden = true;
    return h('div', { class: 'att-audio' }, audio, playBtn, slider, timeEl, speedBtn);
  }

  function renderAttachment(att) {
    const inFlight = att.status === 'sending' || att.status === 'receiving';
    const ready = att.status === 'completed' && att.ready !== false;
    const pct = att.size ? Math.min(100, Math.round(((att.transferred || 0) / att.size) * 100)) : 0;
    const ext = (String(att.filename || '').split('.').pop() || 'FILE').slice(0, 4);
    const card = h('div', { class: 'att-card', 'data-transfer-id': att.id });

    if (ready && att.media_kind === 'image') {
      const src = fileUrl(att.id, false);
      card.append(h('img', { class: 'att-image', src, alt: att.filename, loading: 'lazy', onclick: () => openLightbox(src, att.filename) }));
    } else if (ready && att.media_kind === 'video') {
      card.append(h('video', { class: 'att-video', src: fileUrl(att.id, false), controls: true, playsinline: true, preload: 'metadata' }));
    } else if (ready && (att.media_kind === 'audio' || att.media_kind === 'voice')) {
      card.append(renderAudioPlayer(att));
    }

    if (ready) {
      const preview = AutoYouRich.file(att.filename, fileUrl(att.id));
      if (preview) card.append(preview);
    }
    const metaParts = [formatBytes(att.size)];
    if (inFlight) {
      metaParts.push(`${pct}%`);
      if (att.speed_bps) metaParts.push(formatBytes(att.speed_bps) + '/s');
    } else if (att.status === 'completed' && att.verified) {
      metaParts.push('Verified');
    } else if (att.status === 'failed' || att.status === 'cancelled') {
      metaParts.push(att.error || TRANSFER_TEXT[att.status]);
    }

    card.append(h('div', { class: 'att-file-row' },
      h('span', { class: 'att-ext', text: att.media_kind === 'voice' ? 'MIC' : ext }),
      h('div', { class: 'att-meta' },
        h('div', { class: 'att-name', text: att.filename }),
        h('div', { class: 'att-sub', title: att.verified ? 'The file arrived complete and unchanged.' : null, text: metaParts.join(' · ') }))));

    if (inFlight) {
      card.append(h('div', { class: 'progress-track' }, h('div', { class: 'progress-fill', style: `width:${pct}%` })));
    }

    const actions = h('div', { class: 'att-actions' });
    if (inFlight) {
      actions.append(h('button', {
        type: 'button', class: 'att-mini-btn',
        onclick: () => api('cancel-transfer', { id: att.id }).catch((e) => toast(e.message, { error: true })),
      }, icon('x', 'icon sm'), 'Cancel'));
    } else if (ready) {
      if (TAURI) {
        actions.append(h('button', {
          type: 'button', class: 'att-mini-btn',
          onclick: async () => {
            try { const r = await api('export-file', { id: att.id }); toast('Saved to ' + r.path); }
            catch (e) { toast(e.message, { error: true }); }
          },
        }, icon('download', 'icon sm'), 'Save to Downloads'));
        actions.append(h('button', {
          type: 'button', class: 'att-mini-btn',
          onclick: () => native('reveal_file', { id: att.id }).catch((e) => toast(String(e), { error: true })),
        }, icon('folder', 'icon sm'), platform.os === 'macos' ? 'Show in Finder' : 'Show in folder'));
      } else {
        actions.append(h('a', { class: 'att-mini-btn', href: fileUrl(att.id, true), download: att.filename, style: 'text-decoration:none' },
          icon('download', 'icon sm'), 'Download'));
      }
    }
    if (actions.childNodes.length) card.append(actions);
    return card;
  }

  function renderFilesTab(c, body) {
    if (!Array.isArray(messages[c.id])) loadMessages(c.id);
    const items = [...transfersById.values()].filter((t) => t.conversation === c.id).sort((a, b) => b.at_ms - a.at_ms);
    const offline = c.kind !== 'my-space' && c.status !== 'online';
    const picker = h('input', { type: 'file', multiple: true, class: 'hidden' });
    picker.onchange = async () => {
      for (const f of picker.files || []) await sendBrowserFile(c.id, f);
      picker.value = '';
    };
    const head = h('div', { style: 'max-width:100%;margin:0 auto 14px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap' },
      h('p', { class: 'muted', text: 'Files are encrypted on the way. Verified means that the whole file arrived unchanged.' }),
      button('Send files or media', { kind: 'primary', size: 'sm', iconName: 'paperclip', disabled: offline, onclick: () => picker.click() }),
      picker);
    body.append(head);
    if (!items.length) {
      body.append(h('div', { class: 'empty' },
        illustrationFiles(),
        h('h2', { text: 'No files yet' }),
        h('p', { text: 'Drag and drop files anywhere into this window, paste screenshots, or record a voice note.' })));
      return;
    }
    const list = h('ul', { class: 'list', style: 'max-width:100%;margin:0 auto' });
    for (const t of items) {
      const pct = t.size ? Math.min(100, Math.round(((t.transferred || 0) / t.size) * 100)) : 0;
      list.append(h('li', { class: 'row', 'data-transfer-id': t.id },
        h('span', { class: 'avatar sm', style: 'background:' + hue(t.filename) }, icon(t.media_kind === 'image' ? 'image' : t.media_kind === 'voice' ? 'wave' : 'file', 'icon sm')),
        h('div', { class: 'body' },
          h('div', { class: 'title' }, t.filename, t.verified ? h('span', { class: 'chip verified', title: 'The file arrived complete and unchanged.', text: 'Verified' }) : h('span', { class: 'chip', text: TRANSFER_TEXT[t.status] || sentence(t.status) })),
          h('div', { class: 'meta transfer-meta', text: `${t.direction === 'upload' ? 'Sent' : 'Received'} · ${formatBytes(t.size)}${t.speed_bps ? ' · ' + formatBytes(t.speed_bps) + '/s' : ''} · ${clock(t.at_ms)}` }),
          (t.status === 'sending' || t.status === 'receiving') ? h('div', { class: 'progress-track', style: 'margin-top:6px' }, h('div', { class: 'progress-fill', style: `width:${pct}%` })) : null),
        t.status === 'completed'
          ? (TAURI
            ? button('Save', { size: 'sm', iconName: 'download', onclick: async () => {
              try { const r = await api('export-file', { id: t.id }); toast('Saved to ' + r.path); }
              catch (e) { toast(e.message, { error: true }); }
            } })
            : h('a', { class: 'btn sm', href: fileUrl(t.id, true), download: t.filename }, icon('download', 'icon sm'), 'Save'))
          : (t.status === 'sending' || t.status === 'receiving')
            ? button('Cancel', { size: 'sm', kind: 'danger', onclick: () => api('cancel-transfer', { id: t.id }) })
            : null));
    }
    body.append(list);
  }

  // ---------- Streaming Uploads, Staging & Voice Notes ----------
  async function sendBrowserFile(conversation, file, { kind = '', caption = '', durationMs = null } = {}) {
    const params = new URLSearchParams({
      conversation,
      filename: file.name || 'attachment',
      mime: file.type || 'application/octet-stream',
    });
    if (kind) params.set('kind', kind);
    if (caption) params.set('caption', caption);
    if (durationMs != null) params.set('duration_ms', String(Math.round(durationMs)));
    const endpoint = mediaEndpoint('/api/upload?' + params.toString());
    try {
      const res = await fetch(endpoint, { method: 'POST', body: file });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || 'Upload failed.');
      if (data && data.id) transfersById.set(data.id, data);
      return data;
    } catch (err) {
      toast(err.message || 'Could not send file.', { error: true });
      throw err;
    }
  }

  async function sendLocalPath(conversation, path, caption = '') {
    try {
      const data = await api('send-file', { conversation, path, caption });
      if (data && data.id) transfersById.set(data.id, data);
      return data;
    } catch (err) {
      toast(err.message || 'Could not send file.', { error: true });
      throw err;
    }
  }

  const voiceRec = { active: false, recorder: null, stream: null, ctx: null, raf: 0, chunks: [], startedAt: 0, conversation: null };
  function stopVoiceStreams() {
    cancelAnimationFrame(voiceRec.raf);
    if (voiceRec.stream) voiceRec.stream.getTracks().forEach((t) => t.stop());
    if (voiceRec.ctx) voiceRec.ctx.close().catch(() => {});
    voiceRec.stream = null; voiceRec.ctx = null; voiceRec.recorder = null; voiceRec.active = false;
  }

  async function startVoiceNote(conversation) {
    if (voiceRec.active) return;
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      toast('This window can\'t use the microphone, so it can\'t record voice notes. Send an audio file instead.', { error: true });
      return;
    }
    try {
      let stream;
      try {
        stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true } });
      } catch (e) {
        if (e && (e.name === 'NotAllowedError' || e.name === 'SecurityError')) throw e;
        stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      }
      const mime = MediaRecorder.isTypeSupported('audio/webm;codecs=opus') ? 'audio/webm;codecs=opus'
        : MediaRecorder.isTypeSupported('audio/mp4') ? 'audio/mp4' : '';
      const rec = mime ? new MediaRecorder(stream, { mimeType: mime }) : new MediaRecorder(stream);
      voiceRec.active = true;
      voiceRec.stream = stream;
      voiceRec.recorder = rec;
      voiceRec.chunks = [];
      voiceRec.startedAt = Date.now();
      voiceRec.conversation = conversation;
      rec.ondataavailable = (ev) => { if (ev.data && ev.data.size) voiceRec.chunks.push(ev.data); };
      rec.start(150);
      render();
      attachVoiceWaveform(stream);
    } catch (err) {
      toast(mediaError(err, 'The recording could not start. Try again.'), { error: true });
    }
  }

  function attachVoiceWaveform(stream) {
    const canvas = document.getElementById('voice-wave');
    const timerEl = document.getElementById('voice-timer');
    if (!canvas) return;
    const ctx2d = canvas.getContext('2d');
    const audioCtx = new (window.AudioContext || window.webkitAudioContext)();
    voiceRec.ctx = audioCtx;
    const source = audioCtx.createMediaStreamSource(stream);
    const analyser = audioCtx.createAnalyser();
    analyser.fftSize = 64;
    source.connect(analyser);
    const bins = new Uint8Array(analyser.frequencyBinCount);
    const draw = () => {
      if (!voiceRec.active) return;
      analyser.getByteFrequencyData(bins);
      if (timerEl) timerEl.textContent = formatDuration((Date.now() - voiceRec.startedAt) / 1000);
      ctx2d.clearRect(0, 0, canvas.width, canvas.height);
      const bars = 24;
      const bw = 4;
      const gap = (canvas.width - bars * bw) / (bars - 1);
      ctx2d.fillStyle = getComputedStyle(document.documentElement).getPropertyValue('--primary').trim() || '#3821c4';
      for (let i = 0; i < bars; i++) {
        const val = bins[i % bins.length] / 255;
        const bh = Math.max(4, val * (canvas.height - 4));
        const x = i * (bw + gap);
        const y = (canvas.height - bh) / 2;
        ctx2d.fillRect(x, y, bw, bh);
      }
      voiceRec.raf = requestAnimationFrame(draw);
    };
    draw();
  }

  function finishVoiceNote(sendIt) {
    if (!voiceRec.active || !voiceRec.recorder) return;
    const rec = voiceRec.recorder;
    const conv = voiceRec.conversation;
    const dur = Date.now() - voiceRec.startedAt;
    rec.onstop = async () => {
      const mime = (rec.mimeType || 'audio/webm').split(';')[0].trim();
      const ext = mime.includes('mp4') ? 'm4a' : 'webm';
      const blob = new Blob(voiceRec.chunks, { type: mime });
      stopVoiceStreams();
      render();
      if (sendIt && blob.size > 0) {
        const file = new File([blob], `voice-${new Date().toISOString().slice(11, 19).replace(/:/g, '')}.${ext}`, { type: mime });
        try { await sendBrowserFile(conv, file, { kind: 'voice', durationMs: dur }); }
        catch {
          (stagedFiles[conv] ||= []).push({ file, name: file.name, mime, size: file.size, kind: 'voice', durationMs: dur });
          if (route.id === conv) render();
        }
      }
    };
    rec.stop();
  }

  function composer(c) {
    const offline = c.kind !== 'my-space' && c.status !== 'online';
    const staged = stagedFiles[c.id] || [];
    const wrap = h('div', { class: 'composer-wrap' });

    if (voiceRec.active && voiceRec.conversation === c.id) {
      wrap.append(h('div', { class: 'voice-bar' },
        h('span', { class: 'rec-dot', 'aria-hidden': 'true' }),
        h('span', { id: 'voice-timer', style: 'font-weight:700;font-variant-numeric:tabular-nums', text: '00:00' }),
        h('canvas', { id: 'voice-wave', class: 'wave-canvas', width: '280', height: '30' }),
        button('Cancel', { size: 'sm', kind: 'ghost', onclick: () => finishVoiceNote(false) }),
        button('Send voice note', { size: 'sm', kind: 'primary', iconName: 'send', onclick: () => finishVoiceNote(true) })));
      return wrap;
    }

    if (staged.length) {
      wrap.append(h('div', { class: 'staging-bar' }, staged.map((item, idx) =>
        h('div', { class: 'staged-chip' },
          icon(item.mime && item.mime.startsWith('image/') ? 'image' : 'file', 'icon sm'),
          h('span', { text: item.name }),
          h('button', { type: 'button', title: 'Remove', onclick: () => { staged.splice(idx, 1); render(); } }, icon('x', 'icon sm'))))));
    }

    const fileInput = h('input', { type: 'file', multiple: true, class: 'hidden' });
    fileInput.onchange = () => {
      if (!stagedFiles[c.id]) stagedFiles[c.id] = [];
      for (const f of fileInput.files || []) {
        stagedFiles[c.id].push({ file: f, name: f.name, size: f.size, mime: f.type });
      }
      fileInput.value = '';
      render();
    };

    const attachBtn = button('', { kind: 'ghost', iconName: 'paperclip', title: 'Attach files or media', disabled: offline, onclick: () => fileInput.click() });
    const voiceBtn = button('', { kind: 'ghost', iconName: 'mic', title: 'Record voice note', disabled: offline, onclick: () => startVoiceNote(c.id) });

    const input = h('textarea', {
      class: 'input', rows: '1',
      placeholder: offline ? 'Reconnect to send' : (staged.length ? 'Add a caption' : 'Message ' + (c.space ? 'everyone' : c.name)) + (matchMedia('(max-width: 760px)').matches ? '' : staged.length ? ' or press Enter to send…' : ' or drop files…'),
      'aria-label': 'Message', disabled: offline,
      style: 'font-family:var(--font-ui);font-size:var(--t-15);min-height:44px;resize:none',
    });
    input.value = drafts[c.id] ?? safeSession('get', 'ayc-draft:' + c.id) ?? '';
    input.addEventListener('input', () => { setDraft(c.id, input.value); });
    input.addEventListener('paste', (ev) => {
      const files = [...(ev.clipboardData?.files || [])];
      if (!files.length) return;
      ev.preventDefault();
      if (!stagedFiles[c.id]) stagedFiles[c.id] = [];
      for (const f of files) {
        const fname = f.name && f.name !== 'image.png' ? f.name : `pasted-${Date.now().toString(36)}.png`;
        stagedFiles[c.id].push({ file: new File([f], fname, { type: f.type }), name: fname, size: f.size, mime: f.type });
      }
      render();
    });

    const send = button('', { kind: 'primary', iconName: 'send', title: 'Send', disabled: offline });
    const submit = async () => {
      const text = input.value.trim();
      const pendingFiles = (stagedFiles[c.id] || []).splice(0);
      if (!text && !pendingFiles.length) return;
      input.value = ''; setDraft(c.id, '');
      const restore = (index) => {
        if (index === 0 && text) setDraft(c.id, [text, drafts[c.id]].filter(Boolean).join('\n'));
        (stagedFiles[c.id] ||= []).unshift(...pendingFiles.slice(index));
        if (route.id === c.id) render();
      };
      if (pendingFiles.length) {
        render();
        for (let i = 0; i < pendingFiles.length; i++) {
          const item = pendingFiles[i];
          const cap = i === 0 ? text : '';
          try {
            if (item.path) await sendLocalPath(c.id, item.path, cap);
            else if (item.file) await sendBrowserFile(c.id, item.file, { caption: cap, kind: item.kind, durationMs: item.durationMs });
          } catch { restore(i); return; }
        }
        return;
      }
      try { await api('chat', { conversation: c.id, text }); }
      catch (error) { restore(0); toast(error.message + ' Your draft is ready to send again.', { error: true }); }
    };
    send.onclick = submit;
    input.addEventListener('keydown', (event) => { if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) { event.preventDefault(); submit(); } });
    const assistant = S.personal_agents && !offline && !c.space && !looksLikeServer(c) && c.kind !== 'my-space' ? personal.chatControl(c) : null;
    wrap.append(h('div', { class: 'composer' }, fileInput, attachBtn, voiceBtn, input, send));
    if (assistant) wrap.append(assistant);
    return wrap;
  }

  // ---------- Global Drag-and-Drop (Native Finder + HTML5 Browser) ----------
  function showDropzone(active, label = '') {
    const dz = document.getElementById('dropzone');
    if (!dz) return;
    dz.classList.toggle('hidden', !active);
    if (label) document.getElementById('dropzone-title').textContent = label;
  }

  async function resolveDropTarget() {
    if (route.name === 'convo' && route.id) {
      const c = findConnection(route.id);
      if (c && (c.kind === 'my-space' || c.status === 'online')) return c.id;
    }
    const online = connections().filter((c) => c.kind === 'my-space' || c.status === 'online');
    if (online.length === 1) {
      go('/c/' + encodeURIComponent(online[0].id));
      return online[0].id;
    }
    if (!online.length) {
      toast('Connect to a device first, then drop the files again.', { error: true });
      return null;
    }
    return new Promise((resolve) => {
      let picked = null;
      const d = dialog((box, api2) => {
        append(box, [
          dialogHead('Send these files to…', null, api2),
          h('div', { class: 'choices' }, online.map((c) =>
            button(c.name, { onclick: () => { picked = c.id; api2.close(); go('/c/' + encodeURIComponent(c.id)); resolve(c.id); } }))),
        ]);
      }, { label: 'Pick recipient' });
      d.onclose = () => { if (!picked) resolve(null); };
    });
  }

  let dragDepth = 0;
  window.addEventListener('dragenter', (ev) => {
    if (!ev.dataTransfer?.types?.includes('Files')) return;
    ev.preventDefault();
    dragDepth++;
    const c = route.name === 'convo' ? findConnection(route.id) : null;
    showDropzone(true, c ? `Drop to send to ${c.name}` : 'Drop files or media to send');
  });
  window.addEventListener('dragover', (ev) => {
    if (ev.dataTransfer?.types?.includes('Files')) ev.preventDefault();
  });
  window.addEventListener('dragleave', () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) showDropzone(false);
  });
  window.addEventListener('drop', async (ev) => {
    if (!ev.dataTransfer?.files?.length) return;
    ev.preventDefault();
    dragDepth = 0;
    showDropzone(false);
    if (TAURI) return; // Tauri handles native paths via WindowEvent::DragDrop
    const files = [...ev.dataTransfer.files];
    const target = await resolveDropTarget();
    if (!target) return;
    for (const f of files) await sendBrowserFile(target, f);
  });

  // ---------- Apps & SCTP Web Proxy ----------
  function renderApps(c, body) {
    if (!c.apps.length) {
      body.append(h('div', { class: 'empty' }, h('h2', { text: 'No shared apps' }), h('p', { text: c.name + ' has not shared any apps yet.' })));
      return;
    }
    const list = h('ul', { class: 'list', style: 'max-width:100%;margin:0 auto' });
    for (const app of c.apps) {
      const isWorkspace = c.server && app === 'web-workspace';
      const internet = isInternet(app);
      const open = button(internet ? 'Show how' : isWorkspace ? 'Open in browser' : 'Open', { kind: 'primary', size: 'sm', iconName: internet || isWorkspace ? 'globe' : 'open', disabled: c.status !== 'online' });
      open.onclick = () => busy(open, async () => {
        try {
          const { url } = await api('open-app', { conversation: c.id, app });
          if (internet) {
            showInternetSetup(c.name, url);
          } else {
            await openUrl(url);
          }
        } catch (error) { toast(error.message, { error: true }); }
      });
      list.append(h('li', { class: 'row' },
        h('span', { class: 'avatar sm', style: 'background:' + hue(app) }, icon(internet || isWorkspace ? 'globe' : 'apps', 'icon sm')),
        h('div', { class: 'body' },
          h('div', { class: 'title', text: isWorkspace ? c.name + ' in your browser' : internet ? 'Internet access' : app }),
          h('div', { class: 'meta', text: isWorkspace ? pagesHint(c) : internet ? 'Browse the web through ' + c.name : 'Opens in your browser through the encrypted connection' }),
          isWorkspace && c.proxy_url ? h('div', { class: 'meta', text: 'Address on this computer: ' + localAddress(c.proxy_url) }) : null),
        h('div', { class: 'btn-row' },
          isWorkspace && c.proxy_token ? button('Copy access key', { size: 'sm', iconName: 'copy', title: ACCESS_KEY_HINT, onclick: () => copy(c.proxy_token, 'Access key') }) : null,
          open)));
    }
    body.append(list);
  }

  function renderPeople(c, body) {
    const list = h('ul', { class: 'list', style: 'max-width:100%;margin:0 auto' });
    if (!c.members.length) list.append(h('li', { class: 'list-empty' }, 'Nobody else is here right now.'));
    for (const m of c.members) {
      const me = m.id === S.me.id;
      const visitor = c.kind === 'my-space' && !me ? S.visitors.find((v) => v.id === m.id) : null;
      const target = visitor ? { session: visitor.session, name: m.name, key: m.id } : null;
      list.append(h('li', { class: 'row' }, avatar(m.name, m.id, { status: 'online' }),
        h('div', { class: 'body' }, h('div', { class: 'title', text: m.name + (me ? ' (you)' : '') }), h('div', { class: 'meta', text: m.host ? 'Hosts this space' : 'Online' })),
        target ? h('div', { class: 'btn-row' },
          button('', { iconName: 'phone', title: 'Voice call ' + m.name, size: 'sm', onclick: () => startCall(target, false) }),
          button('', { iconName: 'video', title: 'Video call ' + m.name, size: 'sm', onclick: () => startCall(target, true) })) : null));
    }
    body.append(list);
  }

  // ----- Sharing -----
  let shareFocus = false;
  let detected = null;
  function renderSharing(main) {
    const page = h('div', { class: 'page' });
    append(page, [h('div', { class: 'page-head' }, h('div', {}, h('h1', { text: 'Sharing' }),
      h('p', { class: 'muted', text: 'Choose who can join this device and what you share with them.' })))]);
    if (S.role === 'client') {
      page.append(h('div', { class: 'banner' },
        h('div', { class: 'body' }, h('strong', { text: 'This device is set to Join only. ' }), 'Nobody can connect to it, except with a Peer Link invitation that you accept or make.'),
        button('Change to Both', { kind: 'primary', size: 'sm', onclick: () => api('role', { role: 'both' }).then(() => refresh(true)) })));
    }
    const more = h('section', { class: 'section' },
      h('h2', { text: 'Personal Agents' }),
      h('p', { class: 'muted', text: 'Share a collection of notes and files with a device you trust. Answer its questions yourself or let a model on this computer reply.' }),
      button('Manage agents', { iconName: 'agent', onclick: () => { agentsTab = 'shares'; go('/agents'); } }));
    page.append(h('div', { class: 'sharing-layout' },
      h('div', {}, appsSection(), spaceSection(), more),
      h('div', {}, securitySection(), defaultsSection(), internetSection())));
    main.append(page);
    if (shareFocus) {
      shareFocus = false;
      setTimeout(() => { const el = document.getElementById('share-name'); if (el) { el.scrollIntoView({ block: 'center' }); el.focus(); } }, 50);
    }
  }

  function callSettings() {
    const card = h('section', { class: 'section' }, h('h2', { text: 'Calls' }));
    if (S.settings.managed_calls) {
      card.append(h('p', { class: 'muted', text: 'This computer uses managed call settings. Contact the person who set them up to make changes.' }));
      return card;
    }
    const summary = counts => {
      const n = counts.discovery + counts.relay;
      const amounts = n + (n === 1 ? ' address' : ' addresses') + ' (' + counts.discovery + ' discovery, ' + counts.relay + ' relay)';
      return amounts + (counts.relay && !counts.udp ? '. This list has no UDP relay for native connections.' : '');
    };
    const imported = S.settings.custom_calls;
    const explanation = h('p', { class: 'muted', text: imported ? 'New calls and supported connections use your saved list. Replace it when the credentials expire.'
      : (callsInBrowser() ? 'Calls open in your browser. ' : '') + 'Keep the defaults or import a server list from your provider for restricted networks.' });
    const status = h('p', { class: 'subtle', role: 'status' });
    const add = button(imported ? 'Replace JSON' : 'Import JSON', { size: 'sm', onclick: () => openImport() });
    const actions = h('div', { class: 'btn-row' }, add);
    append(card, [explanation, h('div', { class: 'call-options' }, status, actions)]);
    if (S.settings.local_calls) card.append(h('p', { class: 'subtle', text: 'This computer only is active. External call servers are paused.' }));
    if (imported) {
      status.textContent = 'Custom list saved';
      api('call-settings', { action: 'status' }).then(r => {
        status.textContent = r ? summary(r) : 'No custom list found.';
      }).catch(() => { status.textContent = 'Cannot read this list. Replace it or remove it.'; });
      actions.append(button('Remove', { size: 'sm', onclick: async () => {
        if (!await confirmDialog({ title: 'Remove the server list?', body: 'New calls will use your previous settings. Calls already in progress keep their existing connection.', confirm: 'Remove', danger: true })) return;
        try { await api('call-settings', { action: 'clear' }); await refresh(true); toast('Custom list removed.'); }
        catch (e) { toast(e.message, { error: true }); }
      } }));
    } else {
      const ice = h('input', { class: 'input', value: (S.settings.ice_servers || []).join(', '), placeholder: 'stun:stun.example.org:3478', 'aria-label': 'Call helper server address' });
      ice.onpaste = event => {
        const pasted = event.clipboardData?.getData('text')?.trim();
        if (pasted?.startsWith('[') || pasted?.startsWith('{')) {
          event.preventDefault();
          openImport(pasted);
        }
      };
      const save = button('Save', { size: 'sm', kind: 'primary' });
      save.onclick = () => busy(save, async () => {
        try { await api('settings', { ice_servers: ice.value.split(',').map(v => v.trim()).filter(Boolean) }); toast('Call settings saved.'); refresh(); }
        catch (e) { toast(e.message, { error: true }); }
      });
      status.textContent = S.settings.ice_servers?.length ? 'Custom discovery addresses' : 'Default call settings';
      card.append(h('details', { class: 'call-address', open: Boolean(S.settings.ice_servers?.length) },
        h('summary', { text: 'Enter a discovery address' }),
        h('p', { class: 'subtle', text: 'Enter public addresses here. If your list includes passwords, choose Import JSON.' }),
        h('div', { class: 'input-row' }, ice, save)));
    }
    return card;

    function openImport(initial = '') {
      dialog((box, modal) => {
        const input = h('textarea', { class: 'input call-json', placeholder: 'Paste the JSON from your provider here', autocomplete: 'off', autocapitalize: 'off',
          spellcheck: 'false', maxlength: 16384, 'aria-label': 'Server list JSON' });
        const file = h('input', { type: 'file', accept: '.json,application/json', class: 'hidden', 'aria-label': 'Server list file' });
        const feedback = h('p', { class: 'subtle', role: 'status' });
        const save = button('Save list', { kind: 'primary', disabled: true });
        let sequence = 0, timer;
        const preview = () => {
          const rev = ++sequence;
          save.disabled = true; clearTimeout(timer);
          feedback.textContent = input.value.trim() ? 'Checking format...' : 'Choose a file or paste a list.';
          if (!input.value.trim()) return;
          timer = setTimeout(async () => {
            try {
              const counts = await api('call-settings', { action: 'preview', json: input.value });
              if (sequence !== rev) return;
              feedback.textContent = 'Valid format. ' + summary(counts);
              save.disabled = false;
            } catch (e) { if (sequence === rev) feedback.textContent = e.message; }
          }, 220);
        };
        input.oninput = preview;
        file.onchange = async () => {
          const selected = file.files[0]; if (!selected) return;
          file.value = ''; input.value = ''; preview();
          if (selected.size > 16384) { feedback.textContent = 'Choose a JSON file up to 16 KB.'; return; }
          const rev = sequence;
          try {
            const data = await selected.text();
            if (rev === sequence) { input.value = data; preview(); }
          } catch { feedback.textContent = 'Cannot read this file. Try pasting the list.'; }
        };
        save.onclick = () => busy(save, async () => {
          try {
            input.readOnly = true;
            await api('call-settings', { action: 'save', json: input.value });
            modal.close(); await refresh(true); toast('Saved for new connections.');
          } catch (e) { input.readOnly = false; feedback.textContent = e.message; }
        });
        modal.onclose = () => { ++sequence; clearTimeout(timer); input.value = ''; file.value = ''; };
        append(box, [dialogHead('Import call servers', 'Use a Metered-style JSON array or an object with iceServers. Each entry can have one address or several. Do not paste an API key.', modal),
          h('div', { class: 'auth-form' }, file,
            h('div', { class: 'btn-row' }, button('Choose JSON file', { size: 'sm', onclick: () => file.click() }), h('span', { class: 'subtle', text: 'Up to 16 KB' })),
            input, feedback, h('p', { class: 'subtle', text: 'Only use a provider you trust. Passwords are saved in this local profile. The format check does not contact the servers.' })),
          h('div', { class: 'dialog-foot' }, button('Cancel', { onclick: modal.close }), save)]);
        input.value = initial;
        preview();
      }, { label: 'Import call servers' });
    }
  }

  function securitySection() {
    let mode = S.sharing.mode;
    const auth = authenticatorPanel({ saved: S.sharing.code_set, verified: S.sharing.code_verified, active: mode === 'password_totp' });
    const section = h('section', { class: 'section', style: 'margin-top:0' }, h('h2', { text: 'Who can join' }),
      h('p', { class: 'muted', text: 'Choose what people need besides an invite link. The other ways to connect have their own password, under Ways to connect. If you enter a password or add a code here, they use it too.' }));
    const password = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', id: 'pw1', placeholder: S.sharing.password_set ? 'Leave blank to keep it' : 'At least 8 characters' });
    const confirm = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', id: 'pw2' });
    const every = h('input', { type: 'checkbox', checked: S.sharing.every_session });
    const extras = h('div', { class: 'choice-extra' },
      h('div', { class: 'field' }, h('label', { for: 'pw1', text: S.sharing.password_set ? 'Change password' : 'Password' }), password),
      h('div', { class: 'field' }, h('label', { for: 'pw2', text: 'Type it again' }), confirm),
      h('label', { class: 'toggle', style: 'margin-top:8px' }, every, h('span', {}, h('span', { class: 'title', text: 'Ask every time they connect' }),
        h('span', { class: 'desc', style: 'display:block', text: 'Otherwise the password is asked once, when a device first joins.' }))));
    const save = button('Save', { kind: 'primary' });
    const choices = h('div', { class: 'choices', role: 'radiogroup', 'aria-label': 'Who can join' });
    const draw = () => {
      auth.panel.classList.toggle('hidden', mode !== 'password_totp' && !S.sharing.code_set);
      choices.replaceChildren(...Object.entries(MODE_TEXT).map(([value, text]) => {
        const input = h('input', { type: 'radio', name: 'mode', value, checked: value === mode, onchange: () => { mode = value; draw(); } });
        return h('label', { class: 'choice' }, input, h('div', {},
          h('div', { class: 'title' }, text.title, text.badge ? h('span', { class: 'chip ok', text: text.badge }) : null,
            value === S.sharing.mode ? h('span', { class: 'chip', text: 'Current' }) : null),
          h('div', { class: 'desc', text: text.desc }), value === mode && value.startsWith('password') ? extras : null));
      }));
    };
    draw();
    save.onclick = () => busy(save, async () => {
      if (mode.startsWith('password') && (password.value || !S.sharing.password_set)) {
        if (password.value.length < 8) { toast('Use a password of at least 8 characters.', { error: true }); password.focus(); return; }
        if (password.value !== confirm.value) { toast('The two passwords don\'t match.', { error: true }); confirm.focus(); return; }
      }
      const apply = async () => {
        try {
          await api('security', { mode, password: password.value, every_session: every.checked });
          password.value = ''; confirm.value = '';
          pairingStatusCache = null;
          toast('Saved. ' + MODE_TEXT[mode].title + ' from now on.');
          await refresh(true);
        } catch (error) { toast(error.message, { error: true }); }
      };
      return mode === 'password_totp' ? auth.save(apply) : apply();
    });
    append(section, [choices, auth.panel, h('div', { class: 'btn-row', style: 'margin-top:12px' }, save),
      h('p', { class: 'subtle', style: 'margin-top:8px', text: 'Single-use links you already sent keep working until they expire or AutoYou Connect restarts. Choosing Invite links stops a shareable link you already sent. With the other choices it keeps working and follows the new rule; to stop it, select Invite, then Reset link.' })]);
    return section;
  }

  function authenticatorPanel({ saved, verified, active }) {
    const panel = h('div', { class: 'auth-panel' });
    let ready = verified;
    const draw = () => {
      panel.replaceChildren();
      const status = ready ? (active ? 'On and verified' : 'Key verified') : saved ? 'Check your key' : 'Not set up';
      const detail = ready ? (active ? 'New devices using this method need a code from your authenticator app.' : 'Codes are off here. Choose the option with a six-digit code and save to turn them on.')
        : saved ? 'A key is saved. Enter a code from your app to confirm it works.'
        : 'Scan a QR code or enter your own setup key. Verify a code before you turn this on.';
      const actions = h('div', { class: 'btn-row' });
      if (saved) actions.append(button('Check a code', { size: 'sm', onclick: () => setup('check') }));
      actions.append(button(saved ? 'Rotate key' : 'Set up authenticator', { size: 'sm', onclick: () => setup('enroll') }));
      if (ready && active) actions.append(button('Share a code', { size: 'sm', onclick: () => setup('share') }));
      append(panel, [h('div', { class: 'btn-row' }, icon('shield'), h('strong', { text: 'Authenticator' }),
        h('span', { class: 'chip' + (ready ? ' verified' : ''), role: 'status', text: status })),
        h('p', { class: 'subtle', text: detail }), actions]);
    };
    function setup(action, apply) {
      const enrolling = action === 'enroll', sharing = action === 'share';
      const title = sharing ? 'Share one code' : !enrolling ? 'Check your authenticator' : saved ? 'Rotate your key' : 'Set up authenticator';
      dialog((box, modal) => {
        let pending, closed = false, expires, submitting = false;
        const entry = (label) => h('input', { class: 'input otp-input', type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code',
          maxlength: 6, placeholder: '000000', 'aria-label': label });
        const field = (label, input) => h('label', { class: 'field' }, label, input);
        const code = entry(enrolling ? 'Code from the new key' : 'Current code');
        const old = entry('Code from the old key');
        const error = h('p', { role: 'alert', class: 'setup-error' });
        const form = h('form', { class: 'auth-form', autocomplete: 'off' });
        const stop = () => { if (!submitting) modal.close(); };
        const cancel = button('Cancel', { onclick: stop });
        const submit = button(sharing ? 'Copy code' : apply ? 'Verify and save' : enrolling ? 'Verify key' : 'Check code', { type: 'submit', kind: 'primary' });
        const foot = h('div', { class: 'dialog-foot' }, cancel, submit);
        const closePending = () => {
          if (pending) api('authenticator-cancel', { id: pending }).catch(() => {});
          pending = null;
        };
        modal.onclose = () => {
          closed = true; clearTimeout(expires); closePending();
          form.querySelectorAll('input').forEach(el => { el.value = ''; });
          form.replaceChildren();
        };
        const about = sharing ? 'Enter the newest six digits from your authenticator app. Send them privately to the person joining now. Keep the setup key and QR code to yourself.'
          : !enrolling ? 'Use a fresh code. After this check, wait for the next code before connecting.'
          : saved ? 'Keep the old entry until you verify both codes. The old key will stop working for invite links and password pairing on this device.'
          : 'Use an authenticator app on a device you control. This key works for both invite links and password pairing when you require a code.';
        append(box, [dialogHead(title, about, { close: stop }), form, error]);
        const generate = async (key) => {
          error.textContent = '';
          try {
            if (submitting) return;
            const r = await api('authenticator-begin', { key });
            pending = r.id;
            if (closed) { closePending(); return; }
            clearTimeout(expires);
            expires = setTimeout(() => { if (!closed && !submitting) { modal.close(); toast('Setup expired. Start again with a new key.'); } }, 300000);
            const qr = h('div', { class: 'qr', 'aria-label': 'QR code for your authenticator app' });
            qr.innerHTML = r.qr;
            const secret = h('code', { text: r.secret.replace(/(.{4})/g, '$1 ').trim() });
            const manual = h('details', {}, h('summary', { text: 'Show manual setup key' }),
              h('div', { class: 'setup-key' }, secret, button('Copy setup key', { size: 'sm', onclick: () => copy(r.secret, 'Private key') })));
            form.replaceChildren();
            append(form, [h('div', { class: 'setup-scan' }, qr,
              h('div', {}, h('strong', { text: 'Scan with your authenticator' }),
                h('p', { class: 'subtle', text: 'Keep this QR code private. Setup expires in five minutes.' }), manual,
                button('Enter a setup key instead', { size: 'sm', kind: 'ghost', onclick: enterKey }))),
              r.replacing ? field('Code from the old key', old) : null, field('Code from the new key', code), foot]);
            (r.replacing ? old : code).focus();
          } catch (e) {
            error.textContent = e.message;
            if (!form.childElementCount) form.append(button('Try again', { onclick: () => generate() }), cancel);
          }
        };
        const enterKey = () => {
          if (submitting) return;
          closePending(); clearTimeout(expires); code.value = ''; old.value = ''; error.textContent = '';
          const key = h('input', { type: 'password', class: 'input', autocomplete: 'off', maxlength: 180, 'aria-label': 'Private setup key' });
          const use = button('Use key', { kind: 'primary', onclick: () => busy(use, () => generate(key.value.trim())) });
          key.onkeydown = ev => { if (ev.key === 'Enter') { ev.preventDefault(); use.click(); } };
          form.replaceChildren(field('Private setup key', key),
            h('p', { class: 'subtle', text: 'Enter a Base32 key with at least 32 characters. Your app should use six digits, SHA-1 and a 30-second interval.' }),
            h('div', { class: 'btn-row' }, button('Generate a key', { onclick: () => generate() }), cancel, use));
          key.focus();
        };
        form.onsubmit = async ev => {
          ev.preventDefault();
          if (closed || submitting || (enrolling && !pending)) return;
          if (!/^\d{6}$/.test(code.value) || (form.contains(old) && !/^\d{6}$/.test(old.value))) {
            error.textContent = 'Enter six digits for each code.'; return;
          }
          submitting = true; submit.disabled = cancel.disabled = true;
          try {
            if (sharing) {
              await navigator.clipboard.writeText(code.value);
              modal.close(); toast('Code copied. It expires quickly.'); return;
            }
            await api(enrolling ? 'authenticator-confirm' : 'authenticator-check', { id: pending, code: code.value, current_code: old.value });
            pending = null;
            saved = ready = true;
            S.sharing.code_set = S.sharing.code_verified = true;
            if (pairingStatusCache?.host_pairing) Object.assign(pairingStatusCache.host_pairing, { totp_set: true, totp_verified: true });
            draw();
            modal.close();
            if (apply) await apply();
            else toast(active ? 'Key verified. Use the next code to connect.' : 'Key verified. Save the six-digit option to turn it on.');
          } catch (e) { error.textContent = sharing ? 'Clipboard unavailable. Send the code directly from your authenticator app.' : e.message; }
          finally { submitting = false; submit.disabled = cancel.disabled = false; }
        };
        if (enrolling) generate();
        else { form.append(field('Current code', code), foot); }
      }, { wide: enrolling, dismissible: false, label: title });
    }
    draw();
    return { panel, save: apply => ready ? apply() : setup(saved ? 'check' : 'enroll', apply) };
  }

  function spaceSection() {
    const input = h('input', { type: 'checkbox', checked: S.sharing.space });
    input.onchange = async () => {
      try { await api('space', { enabled: input.checked }); toast(input.checked ? 'This computer is now a space.' : 'Space turned off.'); refresh(); }
      catch (error) { input.checked = !input.checked; toast(error.message, { error: true }); }
    };
    return h('section', { class: 'section' }, h('h2', { text: 'Space' }),
      h('label', { class: 'toggle' }, input, h('span', {}, h('span', { class: 'title', text: 'Make this computer a space' }),
        h('span', { class: 'desc', style: 'display:block', text: 'Everyone connected sees who is online and shares one group chat, with files.' }))));
  }

  function appsSection() {
    const section = h('section', { class: 'section' }, h('h2', { text: 'Shared apps' }),
      h('p', { class: 'muted', text: 'Apps already running on this computer. Devices you allow can use them as if they were there.' }));
    const list = h('ul', { class: 'list' });
    const apps = S.apps.filter((a) => a.kind !== 'proxy');
    if (!apps.length) list.append(h('li', { class: 'list-empty', text: 'Nothing shared yet.' }));
    for (const app of apps) {
      list.append(h('li', { class: 'row' }, h('span', { class: 'avatar sm', style: 'background:' + hue(app.name) }, icon('apps', 'icon sm')),
        h('div', { class: 'body' }, h('div', { class: 'title', text: app.name }), h('div', { class: 'meta', text: targetText(app.target) })),
        button('Stop sharing', { kind: 'danger', size: 'sm', onclick: async () => {
          try { await api('unshare', { name: app.name }); toast('Stopped sharing ' + app.name); refresh(); } catch (error) { toast(error.message, { error: true }); }
        } })));
    }
    const name = h('input', { class: 'input', id: 'share-name', placeholder: 'Name, for example photos', maxlength: '64', autocomplete: 'off' });
    const target = h('input', { class: 'input', id: 'share-target', placeholder: 'Address or port, like 3000', autocomplete: 'off' });
    const share = button('Share', { kind: 'primary' });
    const doShare = (n, t, btn) => busy(btn, async () => {
      try { await api('share', { name: n, target: t }); toast('Sharing ' + n); detected = null; refresh(); }
      catch (error) { toast(error.message, { error: true }); }
    });
    share.onclick = () => {
      const n = name.value.trim() || suggestName(target.value);
      if (!target.value.trim()) { toast('Enter the app\'s address or port number.', { error: true }); target.focus(); return; }
      doShare(n, target.value.trim(), share);
    };
    const found = h('div', { class: 'chip-row', style: 'margin-top:12px', 'aria-live': 'polite' });
    const scan = button('Find running apps', { iconName: 'refresh', size: 'sm' });
    const drawFound = () => {
      found.replaceChildren();
      if (detected === null) return;
      const fresh = detected.filter((d) => !d.shared);
      if (!fresh.length) { found.append(h('span', { class: 'subtle', text: 'No other web apps found. If yours is missing, add it below.' })); return; }
      for (const app of fresh) {
        const label = app.title ? app.title + ' · port ' + app.port : 'App on port ' + app.port;
        const chip = button(label, { size: 'sm', iconName: 'plus', title: 'Share the app at ' + app.target });
        chip.onclick = () => doShare(suggestName(app.title || '', app.port), app.target, chip);
        found.append(chip);
      }
    };
    scan.onclick = () => busy(scan, async () => {
      try { detected = await api('detect-apps'); drawFound(); } catch (error) { toast(error.message, { error: true }); }
    });
    drawFound();
    // Look for local apps only when the owner asks.
    append(section, [list,
      h('div', { class: 'field', style: 'margin-top:16px' }, h('span', { class: 'label', text: 'On this computer' }), found, h('div', {}, scan)),
      h('div', { class: 'field', style: 'margin-top:16px' }, h('span', { class: 'label', text: 'Share by address' }),
        h('div', { class: 'input-row' }, h('label', { class: 'visually-hidden', for: 'share-name', text: 'Name' }), name,
          h('label', { class: 'visually-hidden', for: 'share-target', text: 'Address' }), target, share),
        h('span', { class: 'hint', text: 'Use the address you open the app with, such as http://localhost:3000, or just the number at the end (3000).' })),
      advanced(h('p', { class: 'muted', text: 'To share something that is not a web page, such as a database, start its address with tcp://, for example tcp://127.0.0.1:5432.' }))]);
    return section;
  }

  function suggestName(text, port) {
    const base = String(text || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 24);
    return base || (port ? 'app-' + port : 'web');
  }

  function internetSection() {
    const proxy = S.apps.find((a) => a.kind === 'proxy');
    const on = h('input', { type: 'checkbox', checked: Boolean(proxy) });
    const lan = h('input', { type: 'checkbox', checked: Boolean(proxy && proxy.lan), disabled: !proxy });
    const apply = async () => {
      try {
        await api('share-internet', { enabled: on.checked, lan: lan.checked });
        toast(on.checked ? 'Devices with the Internet permission can now browse through this computer.' : 'Stopped sharing this computer\'s internet.');
        refresh();
      } catch (error) { toast(error.message, { error: true }); refresh(); }
    };
    on.onchange = apply; lan.onchange = apply;
    return h('section', { class: 'section' }, h('h2', { text: 'Internet access' }),
      h('label', { class: 'toggle' }, on, h('span', {}, h('span', { class: 'title', text: 'Let devices browse through this computer' }),
        h('span', { class: 'desc', style: 'display:block', text: 'Devices with the Internet permission can load websites through this computer\'s internet connection. Enable Web apps and Internet for each paired connection in Devices.' }))),
      h('label', { class: 'toggle', style: 'margin-left:52px' }, lan, h('span', {}, h('span', { class: 'title', text: 'Include this computer and its local network' }),
        h('span', { class: 'desc', style: 'display:block', text: 'They can also reach other things on your network, such as the router or a printer. Leave this off unless you need it.' }))));
  }

  function permissionChips(selected, name, temporary = false) {
    return h('div', { class: 'chip-row' }, PERMISSIONS.filter(([key]) => !temporary || !['pap', 'control'].includes(key)).map(([value, label]) =>
      h('label', { class: 'check-chip' }, h('input', { type: 'checkbox', value, name, checked: selected.includes(value) }), label)));
  }
  function chosen(container) { return [...container.querySelectorAll('input:checked')].map((i) => i.value); }

  function defaultsSection() {
    const chips = permissionChips(S.sharing.permissions, 'default-perm');
    const save = button('Save', { kind: 'primary', size: 'sm' });
    save.onclick = () => busy(save, async () => {
      try { await api('permissions', { permissions: chosen(chips) }); toast('New devices get these permissions.'); refresh(); }
      catch (error) { toast(error.message, { error: true }); }
    });
    return h('section', { class: 'section' }, h('h2', { text: 'What new devices can do' }),
      h('p', { class: 'muted', text: 'Applies to new connections through your Connect invites. Change each invited device in Devices.' }),
      chips, h('div', { class: 'btn-row', style: 'margin-top:12px' }, save));
  }

  // ----- Devices -----
  const expanded = new Set();
  function renderDevices(main) {
    const page = h('div', { class: 'page' });
    append(page, [h('div', { class: 'page-head' }, h('div', {}, h('h1', { text: 'Devices' }),
      h('p', { class: 'muted', text: 'Invite permissions persist. Other pairings start with Web apps and Internet off each time. Change their permissions here while connected.' })),
    S.role === 'client' ? null : button('Invite someone', { kind: 'primary', iconName: 'link', onclick: openInvite }))]);
    const list = h('ul', { class: 'list' });
    if (!S.devices.length) list.append(h('li', { class: 'list-empty', text: 'No devices yet. When someone joins with your invite link, they appear here.' }));
    for (const d of S.devices) {
      const name = d.name || 'Device ' + d.short_id;
      const open = expanded.has(d.id);
      const row = h('li', { class: 'row', style: 'flex-wrap:wrap' },
        avatar(name, d.id, { status: d.online ? 'online' : 'offline' }),
        h('div', { class: 'body' }, h('div', { class: 'title', text: name }),
          h('div', { class: 'meta', text: (d.online ? 'Connected now' : 'Last seen ' + ago(d.last_seen_ms)) + ' · ID ' + d.short_id })),
        button(open ? 'Done' : 'Permissions', { size: 'sm', onclick: () => { if (open) expanded.delete(d.id); else expanded.add(d.id); render(); } }));
      if (open) {
        const chips = permissionChips(d.permissions, 'perm-' + d.id, !!d.pairing_session);
        const displayName = h('input', { class: 'input', maxlength: 64, value: name, 'aria-label': 'Display name for ' + name });
        const save = button('Save permissions', { kind: 'primary', size: 'sm' });
        save.onclick = () => busy(save, async () => {
          try { if (!d.id.startsWith('server:') && displayName.value.trim() !== name) await api('rename-peer', { id: d.id, name: displayName.value });
            await api('permissions', { id: d.id, pairing_session: d.pairing_session, permissions: chosen(chips) }); toast(d.pairing_session ? 'Saved for this connection.' : 'Saved. ' + name + ' reconnects with the new permissions.'); refresh(); }
          catch (error) { toast(error.message, { error: true }); }
        });
        row.append(h('div', { class: 'details', style: 'flex-basis:100%;padding-left:48px' }, d.id.startsWith('server:') ? null : h('label', {class:'field'}, 'Display name in this space', displayName), chips,
          h('div', { class: 'btn-row', style: 'margin-top:12px' }, save,
            d.pairing_session ? button('Disconnect', {kind:'danger',size:'sm',onclick: async () => {
              try { await api(d.id.startsWith('server:') ? 'disconnect' : 'close-visitor', {id:d.id}); refresh(); } catch(error){toast(error.message,{error:true});}
            }}) : button('Remove device', { kind: 'danger', size: 'sm', onclick: () => removeDevice({ id: d.id, name }) }))));
      }
      list.append(row);
    }
    page.append(list);
    main.append(page);
  }

  async function removeDevice(d) {
    if (await confirmDialog({ title: 'Remove ' + d.name + '?', body: S.sharing.mode === 'invite' ? 'It disconnects now and needs a new invite link to come back.' : 'It disconnects now, but it can come back with your shareable link' + ({ password: ' and password', password_totp: ', password and code' }[S.sharing.mode] || '') + '. To stop that, select Invite, then Reset link.', confirm: 'Remove device', danger: true })) {
      try { await api('revoke', { id: d.id }); toast('Removed ' + d.name); refresh(); } catch (error) { toast(error.message, { error: true }); }
    }
  }

  // ----- Settings -----
  function renderSettings(main) {
    const page = h('div', { class: 'page' });
    append(page, [h('div', { class: 'page-head' }, h('div', {}, h('h1', { text: 'Settings' })))]);

    const name = h('input', { class: 'input', id: 'set-name', value: S.me.name, maxlength: '64' });
    const saveName = button('Save', { kind: 'primary' });
    saveName.onclick = () => busy(saveName, async () => {
      try { await api('rename', { name: name.value }); toast('Renamed to ' + name.value.trim()); refresh(); } catch (error) { toast(error.message, { error: true }); }
    });
    page.append(h('section', { class: 'section', style: 'margin-top:0' }, h('h2', { text: 'This device' }),
      h('div', { class: 'field' }, h('label', { for: 'set-name', text: 'Name' }), h('div', { class: 'input-row' }, name, saveName),
        h('span', { class: 'hint', text: 'Shown to the people, spaces, and servers you connect with.' }))));

    const curRole = S.role || 'both';
    const roleSeg = h('div', { class: 'segmented', role: 'group', 'aria-label': 'What this device does' },
      ['both', 'host', 'client'].map((r) =>
        h('button', { type: 'button', 'aria-pressed': String(curRole === r), onclick: async () => {
          try { await api('role', { role: r }); toast('Role: ' + ROLE_TEXT[r].sub); refresh(true); }
          catch (e) { toast(e.message, { error: true }); }
        } }, ROLE_TEXT[r].sub)));
    page.append(h('section', { class: 'section' }, h('h2', { text: 'Role' }),
      h('p', { class: 'muted', text: (ROLE_TEXT[curRole] || ROLE_TEXT.both).desc }),
      roleSeg));

    const current = S.settings.network;
    const options = [['public', 'Anywhere'], ['direct', 'Same network'], ['quic', 'Direct only (advanced)'], ['relay', 'My own relay']];
    // A temporary or command-line profile can be restricted to this computer.
    // Only show that selection when active. It is not a custom relay address.
    if (current === 'loopback') options.unshift(['loopback', 'This computer only']);
    let choice = options.some(([id]) => id === current) ? current : 'relay';
    const relay = h('input', { class: 'input', placeholder: 'https://relay.example.com', value: choice === 'relay' ? current : '', 'aria-label': 'Relay address' });
    const desc = h('p', { class: 'muted', style: 'margin-top:8px' });
    const seg = h('div', { class: 'segmented', role: 'group', 'aria-label': 'Network' });
    const netText = {
      loopback: 'Invite links only work on this computer. Choose another setting to connect with other computers.',
      public: 'Devices connect directly when they can. When they can\'t, a relay passes along the encrypted data, which it cannot read.',
      direct: 'Invite links use no relay, so they usually work only on the same network or over a VPN. This does not change the other ways to connect.',
      quic: 'Devices connect straight to this one and no relay is used. This is lighter for the computer, but it only works on the same network, over a VPN, or when your router is set to let connections in.',
      relay: 'Uses a relay server you run yourself. It passes along the encrypted data, which it cannot read.',
    };
    const drawNet = () => {
      seg.replaceChildren(...options.map(([value, label]) =>
        h('button', { type: 'button', 'aria-pressed': String(choice === value), onclick: () => { choice = value; drawNet(); } }, label)));
      saveNet.disabled = choice === 'loopback';
      desc.textContent = netText[choice];
      relay.classList.toggle('hidden', choice !== 'relay');
    };
    const saveNet = button('Save', { kind: 'primary', size: 'sm' });
    drawNet();
    const restartNote = h('div', { class: 'banner hidden', style: 'margin-top:12px' }, h('div', { class: 'body', text: 'Restart AutoYou Connect to use the new network setting.' }),
      platform.desktop ? button('Restart now', { kind: 'primary', size: 'sm', onclick: () => native('restart') }) : null);
    saveNet.onclick = () => busy(saveNet, async () => {
      const network = choice === 'relay' ? relay.value.trim() : choice;
      if (choice === 'relay' && !network.startsWith('https://')) { toast('Enter the relay\'s address. It starts with https://.', { error: true }); relay.focus(); return; }
      try { const r = await api('settings', { network }); restartNote.classList.toggle('hidden', !r.restart_required); toast('Network setting saved.'); }
      catch (error) { toast(error.message, { error: true }); }
    });
    page.append(h('section', { class: 'section' }, h('h2', { text: 'Network' }), seg, desc, relay,
      h('div', { class: 'btn-row', style: 'margin-top:12px' }, saveNet), restartNote));

    page.append(callSettings());

    page.append(appearance());

    if (platform.desktop && !platform.store && platform.autostart !== null) {
      const autostart = h('input', { type: 'checkbox', checked: Boolean(platform.autostart) });
      autostart.onchange = async () => {
        try { platform.autostart = await native('set_autostart', { enabled: autostart.checked }); toast(autostart.checked ? 'Starts when you sign in.' : 'No longer starts at sign-in.'); }
        catch (error) { autostart.checked = !autostart.checked; toast(String(error), { error: true }); }
      };
      page.append(h('section', { class: 'section' }, h('h2', { text: 'Startup' }),
        h('label', { class: 'toggle' }, autostart, h('span', {}, h('span', { class: 'title', text: 'Start when I sign in' }),
          h('span', { class: 'desc', style: 'display:block', text: 'Keeps your connections ready in the menu bar / system tray.' })))));
    }

    page.append(h('section', { class: 'section' }, h('h2', { text: 'About' }),
      h('ul', { class: 'list' },
      h('li', { class: 'row' }, h('div', { class: 'body' }, h('div', { class: 'title', text: 'Connect device ID' }), h('div', { class: 'mono', text: S.me.id }),
        h('div', { class: 'hint', text: 'Identifies this device in Connect invite links. Cloud Pair uses the computer IDs in your AutoYou account.' })),
          button('Copy', { size: 'sm', iconName: 'copy', onclick: () => copy(S.me.id, 'Connect device ID') })),
        h('li', { class: 'row' }, h('div', { class: 'body' }, h('div', { class: 'title', text: 'Version' }), h('div', { class: 'meta', text: [platform.version, OS_TEXT[S.settings.os] || S.settings.os].filter(Boolean).join(' · ') || '—' }))))));
    const sections = [...page.querySelectorAll(':scope > .section')];
    const grid = h('div', { class: 'settings-layout' }, sections);
    page.append(grid);
    main.append(page);
  }

  // ----- Ways to connect (the pairing modes other AutoYou apps and servers also have) -----
  const HOST_HEADING = 'Let devices connect to this one';
  const JOIN_HEADING = 'Connect to another device';
  const CODE_PLACEHOLDER = '6-digit code (if it asks for one)';
  function advanced(...children) { return h('details', { class: 'advanced' }, h('summary', { text: 'Advanced' }), children); }
  function signalText(rssi) { return rssi >= -60 ? 'Strong signal' : rssi >= -80 ? 'Good signal' : 'Weak signal'; }
  function localPairText(url) {
    const port = (/:(\d+)\/?$/.exec(url) || [])[1];
    if (/\/\/(127\.0\.0\.1|localhost|\[::1\])/.test(url)) return 'On, but only for apps on this device: ' + url;
    if (/\/\/(0\.0\.0\.0|\[::\])/.test(url)) {
      return 'On. On the other device, enter this device\'s network address, then :' + port + ', for example http://192.168.1.25:' + port + '. The address is in this device\'s network settings.';
    }
    return 'On. On the other device, enter ' + url;
  }
  const REPLY_AS_TEXT = 'If the link doesn\'t open AutoYou there, copy the reply as text and paste it in the app.';
  let pairingTab = 'peer_link';
  // Preserve the outgoing Auto Pair text across status refreshes, never the password or code.
  let manualPair = null;
  let pairingExpanded = false;
  let pairingStatusCache = null;
  let cloudSignInView = null;

  async function refreshCloudSignIn() {
    const view = cloudSignInView;
    if (route.name !== 'pairing' || pairingTab !== 'cloud' || !view || !view.element.isConnected) return;
    try {
      const status = await api('pairing-status');
      if (cloudSignInView !== view || !view.element.isConnected) return;
      pairingStatusCache = status;
      view.update(status.cloud_pair || {});
    } catch (e) {
      if (cloudSignInView === view && view.element.isConnected) {
        view.error.textContent = e.message;
        view.error.style.display = '';
      }
    }
  }

  document.addEventListener('keydown', (event) => {
    if (event.altKey || event.ctrlKey || event.metaKey || !event.target.matches?.('button[role="tab"]')) return;
    const keys = ['ArrowLeft', 'ArrowRight', 'Home', 'End'];
    if (!keys.includes(event.key)) return;
    const group = event.target.closest('[role="tablist"]');
    if (!group) return;
    const tabs = Array.from(group.querySelectorAll('button[role="tab"]:not(:disabled)'));
    const i = tabs.indexOf(event.target);
    const n = event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 :
      (i + (event.key === 'ArrowLeft' ? -1 : 1) + tabs.length) % tabs.length;
    event.preventDefault();
    tabs[n].click();
    document.querySelector('#main [role="tablist"] [aria-selected="true"]')?.focus();
  });

  // A blank authenticator field must never silently select a weaker owner mode.
  function ownerCodeField() {
    return h('input', { class: 'input', type: 'password', inputmode: 'numeric', autocomplete: 'one-time-code',
      maxlength: '6', 'aria-label': 'Authenticator code', placeholder: '6-digit authenticator code' });
  }

  function ownerReady(password, code) {
    if (!password.value.trim()) {
      toast('Enter the computer password.', { error: true });
      password.focus();
      return false;
    }
    if (!/^[0-9]{6}$/.test(code.value)) {
      toast('Enter the current 6-digit authenticator code.', { error: true });
      code.focus();
      return false;
    }
    return true;
  }

  function renderPairing(main) {
    const page = h('div', { class: 'page' });
    const refreshBtn = button('Refresh', { size: 'sm', iconName: 'refresh' });
    const canInvite = S.role !== 'client';
    const canJoin = S.role !== 'host';
    const quick = h('div', { class: 'pair-start' });
    const choice = (title, detail, label, iconName, action, primary) =>
      h('section', { class: 'section' },
        h('div', { class: 'pair-emblem' }, icon(iconName)),
        h('h2', { text: title }), h('p', { class: 'muted', text: detail }),
        button(label, { iconName, kind: primary ? 'primary' : '', onclick: action }));
    if (canInvite) quick.append(choice('Share from this computer',
      S.sharing.mode === 'invite' ? 'Send a private link. It works once and expires in 10 minutes.'
        : 'Check who can join under Sharing, then send your link privately.',
      'Invite someone', 'link', openInvite, true));
    if (canJoin) quick.append(choice('Have an invitation?',
      'Paste a link from someone you trust to open their shared apps or start a chat.',
      'Join with a link', 'join', () => openJoin(), !canInvite));
    const devices = connections().filter((c) => c.kind !== 'my-space');
    const shortcuts = h('div', { class: 'actions', 'aria-label': 'Auto Pair', role: 'group' });
    page.append(h('div', { class: 'page-head' }, h('div', {},
      h('h1', { text: 'Auto Pair' }),
      h('p', { class: 'muted', text: platform.store
        ? 'Choose a device or share an invitation. No account needed.'
        : 'Choose a device or share an invitation. AutoYou Cloud is optional.' }))));
    if (devices.length) {
      page.append(h('section', { class: 'section' }, h('h2', { text: 'Devices' }),
        connectionList(devices)));
    }
    page.append(shortcuts, quick);

    // The Mac App Store build has no account sign-in, so it leaves out Cloud Pair.
    const tabs = [
      ['offline_pap', 'Agent invite'],
      ['telegram', 'Telegram Link'],
      ['local', 'Local Pair'],
      ['autopair', 'Auto Pair'],
      ['cloud', 'Cloud Pair'],
      ['bluetooth', 'Bluetooth Pair'],
      ['peer_link', 'Peer Link'],
    ].filter(([id]) => !(platform.store && id === 'cloud') && !(id === 'bluetooth' && S.bluetooth_available === false));
    if (!tabs.some(([id]) => id === pairingTab)) pairingTab = 'offline_pap';
    const tabBar = h('div', { class: 'segmented subnav', role: 'tablist', 'aria-label': 'Ways to connect' });
    const bodyBox = h('div', {});
    const drawTabs = () => {
      tabBar.replaceChildren(...tabs.map(([id, label]) =>
        h('button', {
          type: 'button', role: 'tab', 'aria-selected': String(pairingTab === id),
          onclick: () => { pairingTab = id; drawTabs(); drawTabBody(); tabBar.querySelector('[aria-selected="true"]')?.focus({ preventScroll: true }); },
        }, label)));
    };

    const drawTabBody = () => {
      const ps = pairingStatusCache;
      cloudSignInView = null;
      bodyBox.replaceChildren();
      if (!ps) {
        bodyBox.append(h('p', { class: 'muted', text: 'Loading…' }));
        return;
      }
      const canHost = S.role !== 'client';
      const canClient = S.role !== 'host';

      // The password for every way below. An agent invite has its own PIN instead.
      const hp = ps.host_pairing || {};
      const open = hp.security_mode === 'normal';
      const passwordMissing = canHost && !open && !hp.password_set;
      if (canHost && pairingTab !== 'offline_pap' && pairingTab !== 'peer_link') {
        const secSel = h('select', { class: 'input', 'aria-label': 'What other devices need' },
          h('option', { value: 'secure', selected: hp.security_mode === 'secure' }, 'Password (Secure)'),
          h('option', { value: 'secure_professional', selected: hp.security_mode === 'secure_professional' }, 'Password and 6-digit code'),
          h('option', { value: 'normal', selected: hp.security_mode === 'normal' }, 'No password (Normal, not recommended)'));
        const hostPw = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', 'aria-label': 'Password for this device', placeholder: hp.password_set ? 'New password (optional)' : 'At least 8 characters' });
        const auth = authenticatorPanel({ saved: hp.totp_set, verified: hp.totp_verified,
          active: hp.security_mode === 'secure_professional' && hp.password_set });
        const showCodeNote = () => auth.panel.classList.toggle('hidden', secSel.value !== 'secure_professional' && !hp.totp_set);
        secSel.onchange = showCodeNote;
        showCodeNote();
        const saveHostSec = button('Save', { kind: 'primary', size: 'sm' });
        saveHostSec.onclick = () => busy(saveHostSec, async () => {
          if (secSel.value !== 'normal' && (hostPw.value || !hp.password_set) && hostPw.value.length < 8) {
            toast('Use a password of at least 8 characters.', { error: true }); hostPw.focus(); return;
          }
          const apply = async () => {
            try {
              pairingStatusCache = await api('pairing-config', { security_mode: secSel.value, password: hostPw.value || undefined });
              hostPw.value = '';
              toast('Saved.');
              drawTabBody();
            } catch (e) { toast(e.message, { error: true }); }
          };
          return secSel.value === 'secure_professional' ? auth.save(apply) : apply();
        });
        bodyBox.append(h('section', { class: 'section', style: 'margin-top:0' },
          h('h2', { text: 'Password for this device' }),
          h('p', { class: 'muted', text: 'Other devices need this when they connect in one of the ways below.' }),
          passwordMissing ? h('div', { class: 'banner', style: 'margin:12px 0 0' }, h('div', { class: 'body', text: 'Set a password first. Until then, other devices can\'t connect in any of these ways.' })) : null,
          h('div', { class: 'input-row password-controls', style: 'margin-top:12px' }, secSel, hostPw, saveHostSec),
          auth.panel));
      }

      if (pairingTab === 'peer_link') {
        const pl = ps.peer_link || {};
        const keyIn = h('input', { class: 'input', id: 'peer-link-key', value: pl.key || '', 'aria-label': 'Peer Link key', placeholder: 'Your key for invitations you make', spellcheck: 'false' });
        const otherKey = h('input', { class: 'input', type: 'password', autocomplete: 'off', 'aria-label': 'Key for this invitation', placeholder: 'Key from the other device' });
        const saveKeyBtn = button('Save key', { size: 'sm' });
        const newKeyBtn = button('New key', { size: 'sm' });
        const copyKeyBtn = button('Copy key', { size: 'sm', iconName: 'copy', onclick: () => copy(keyIn.value, 'Peer Link key') });
        saveKeyBtn.onclick = () => busy(saveKeyBtn, async () => {
          try { const r = await api('peer-link-key', { key: keyIn.value }); keyIn.value = r.key || ''; toast('Peer Link key saved.'); await loadPairingStatus(); }
          catch (e) { toast(e.message, { error: true }); }
        });
        newKeyBtn.onclick = () => busy(newKeyBtn, async () => {
          try { const r = await api('peer-link-key', { regenerate: true }); keyIn.value = r.key || ''; toast('New Peer Link key ready.'); await loadPairingStatus(); }
          catch (e) { toast(e.message, { error: true }); }
        });

        const offerIn = h('textarea', { class: 'input', id: 'peer-link-offer-in', rows: '3', 'aria-label': 'Peer Link invitation', placeholder: 'Paste the invitation here', spellcheck: 'false' });
        const replyOut = h('textarea', { class: 'input', id: 'peer-link-reply-out', rows: '3', readonly: true, 'aria-label': 'Your reply', placeholder: 'Your reply appears here' });
        const replyMeta = h('div', { class: 'subtle', role: 'status', style: 'margin:8px 0' });
        const replyQr = h('div', { style: 'margin-top:8px' });
        let lastRawReply = '';
        let lastShareReply = '';
        const acceptBtn = button('Accept and make reply', { kind: 'primary', size: 'sm' });
        const copyReplyLinkBtn = button('Copy reply link', { size: 'sm', iconName: 'copy', onclick: () => copy(lastShareReply || replyOut.value, 'Peer Link reply link') });
        const copyReplyRawBtn = button('Copy reply as text', { size: 'sm', onclick: () => copy(lastRawReply || replyOut.value, 'Peer Link reply') });
        // The reply is made once for each invitation, so the button returns when another one is pasted.
        const showReply = (ready) => {
          acceptBtn.classList.toggle('hidden', ready);
          for (const el of [copyReplyLinkBtn, copyReplyRawBtn, replyOut, replyMeta, replyQr]) el.classList.toggle('hidden', !ready);
        };
        showReply(false);
        offerIn.addEventListener('input', () => showReply(false));
        acceptBtn.onclick = () => busy(acceptBtn, async () => {
          try {
            const r = await api('peer-link-accept', { message: offerIn.value, authenticator: otherKey.value });
            otherKey.value = '';
            lastRawReply = r.reply || '';
            lastShareReply = r.share_url || r.reply || '';
            replyOut.value = lastShareReply;
            replyMeta.textContent = 'Reply ready for ' + (r.peer_name || 'the other device') + '. Send it back to that device to finish connecting. ' + REPLY_AS_TEXT;
            replyQr.innerHTML = r.qr || '';
            showReply(true);
          } catch (e) { toast(e.message, { error: true }); }
        });

        const outOffer = h('textarea', { class: 'input', id: 'peer-link-offer-out', rows: '3', readonly: true, 'aria-label': 'Your invitation', placeholder: 'Your invitation appears here' });
        const ansIn = h('textarea', { class: 'input', id: 'peer-link-answer-in', rows: '3', 'aria-label': 'Reply from the other device', placeholder: 'Paste the reply here', spellcheck: 'false' });
        const makeOfferBtn = button('1. Make invitation', { size: 'sm' });
        const copyOfferBtn = button('Copy invitation', { size: 'sm', iconName: 'copy', onclick: () => copy(outOffer.value, 'Peer Link invitation') });
        const finishBtn = button('2. Finish connecting', { kind: 'primary', size: 'sm' });
        makeOfferBtn.onclick = () => busy(makeOfferBtn, async () => {
          try {
            const r = await api('peer-link-offer', { authenticator: keyIn.value || undefined });
            if (r.authenticator) keyIn.value = r.authenticator;
            outOffer.value = r.share_url || r.command || '';
            toast('Invitation ready. Send it to the other device, then paste its reply here.');
          } catch (e) { toast(e.message, { error: true }); }
        });
        finishBtn.onclick = () => busy(finishBtn, async () => {
          try {
            const r = await api('peer-link-complete', { answer: ansIn.value });
            toast('Connected with Peer Link.');
            await refresh(true);
            go('/c/' + encodeURIComponent(r.conversation));
          } catch (e) { toast(e.message, { error: true }); }
        });

        bodyBox.append(
          h('section', { class: 'section', style: 'margin-top:0' },
            h('h2', { text: 'Peer Link key' }),
            h('p', { class: 'muted', text: 'Use this key when you invite another device. Share it privately with that person.' }),
            h('p', { class: 'muted', text: 'Web apps and internet access start off. Allow them in Devices for this connection only.' }),
            h('p', { class: 'muted', text: 'To open apps that the other device shares, make the invitation on this device.' }),
            h('div', { class: 'field' }, keyIn),
            h('div', { class: 'btn-row', style: 'margin-top:8px' }, saveKeyBtn, newKeyBtn, copyKeyBtn)),
          h('section', { class: 'section' },
            h('h2', { text: 'Accept an invitation' }),
            h('p', { class: 'muted', text: 'Paste the other device\'s key and invitation below. Send your reply back to it. Your own key stays the same.' }),
            h('div', { class: 'field' }, otherKey, offerIn),
            h('div', { class: 'btn-row', style: 'margin:8px 0' }, acceptBtn, copyReplyLinkBtn, copyReplyRawBtn),
            replyMeta,
            h('div', { class: 'field' }, replyOut),
            replyQr),
          h('section', { class: 'section' },
            h('h2', { text: 'Invite another device' }),
            h('p', { class: 'muted', text: 'Make an invitation and send it to the other AutoYou app. Then paste its reply here.' }),
            h('div', { class: 'btn-row', style: 'margin:8px 0' }, makeOfferBtn, copyOfferBtn, finishBtn),
            h('div', { class: 'field' }, outOffer),
            h('div', { class: 'field' }, ansIn)));
      } else if (pairingTab === 'offline_pap') {
        bodyBox.append(buildOfflinePapPairingPanel());
      } else if (pairingTab === 'telegram') {
        const tg = ps.telegram_link || {};
        if (canHost) {
          const tok = h('input', { class: 'input', type: 'password', 'aria-label': 'Bot token that lets others reach this device', placeholder: tg.host_token_set ? 'Bot token saved' : 'Bot token from @BotFather' });
          const apiBase = h('input', { class: 'input', value: tg.api_base || '', 'aria-label': 'Telegram address', placeholder: 'Usual Telegram address' });
          const allowNew = h('input', { type: 'checkbox', checked: tg.allow_new_devices !== false });
          const policy = h('select', { class: 'input', 'aria-label': 'Which devices can connect' },
            h('option', { value: 'approve' }, 'Devices I approve (recommended)'),
            h('option', { value: 'listed' }, 'Only devices I add'),
            h('option', { value: 'anyone' }, 'Any device that knows the password'));
          policy.value = tg.policy || (tg.allow_new_devices === false ? 'listed' : 'approve');
          policy.onchange = async () => {
            try { await api('telegram-host-policy', { policy: policy.value }); toast('Saved.'); await loadPairingStatus(); }
            catch (e) { toast(e.message, { error: true }); }
          };
          const addName = h('input', { class: 'input', 'aria-label': 'Bot name of a device', placeholder: 'Its bot, like @my_phone_bot' });
          const addBtn = button('Add', { size: 'sm' });
          addBtn.onclick = () => busy(addBtn, async () => {
            try { const r = await api('telegram-host-policy', { add: addName.value }); toast('@' + r.added + ' can connect now.'); addName.value = ''; await loadPairingStatus(); }
            catch (e) { toast(e.message, { error: true }); }
          });
          const startBtn = button(tg.host_running ? 'Restart' : 'Turn on', { kind: 'primary', size: 'sm' });
          const stopBtn = tg.host_running ? button('Turn off', { kind: 'danger', size: 'sm' }) : null;
          startBtn.onclick = () => busy(startBtn, async () => {
            try {
              const r = await api('telegram-host-configure', { enabled: true, bot_token: tok.value || undefined, api_base: apiBase.value, allow_new_devices: allowNew.checked });
              toast('Telegram Link is on' + (r.bot_username ? ' as @' + r.bot_username : '') + '.');
              await loadPairingStatus();
            } catch (e) { toast(e.message, { error: true }); }
          });
          if (stopBtn) stopBtn.onclick = () => busy(stopBtn, async () => {
            try { await api('telegram-host-configure', { enabled: false }); toast('Telegram Link is off.'); await loadPairingStatus(); }
            catch (e) { toast(e.message, { error: true }); }
          });
          const decide = async (action, request, done) => {
            try { await api(action, { bot: String(request.bot_id) }); toast(done); await loadPairingStatus(); }
            catch (e) { toast(e.message, { error: true }); }
          };
          const requestList = h('ul', { class: 'list', style: 'margin-top:10px' });
          for (const r of tg.pending_requests || []) {
            requestList.append(h('li', { class: 'row' },
              h('div', { class: 'body' }, h('div', { class: 'title', style: 'white-space:normal;overflow-wrap:anywhere', text: '@' + r.username + ' wants to connect' }), h('div', { class: 'meta', style: 'white-space:normal', text: 'Approve only your own device · Asked ' + ago(r.requested_ms) + ' · Bot ID ' + r.bot_id })),
              button('Approve', { kind: 'primary', size: 'sm', onclick: () => decide('telegram-host-approve', r, 'Approved @' + r.username) }),
              button('Ignore', { size: 'sm', onclick: () => decide('telegram-host-dismiss', r, 'Request ignored') })));
          }
          const enrolledList = h('ul', { class: 'list', style: 'margin-top:10px' });
          for (const d of tg.enrolled_devices || []) {
            enrolledList.append(h('li', { class: 'row' },
              h('div', { class: 'body' }, h('div', { class: 'title', text: '@' + d.username }), h('div', { class: 'meta', text: (d.last_seen_ms ? 'Last seen ' + ago(d.last_seen_ms) : 'Approved, not connected yet') + ' · Bot ID ' + d.bot_id })),
              button('Remove', { kind: 'danger', size: 'sm', onclick: async () => { await api('telegram-host-revoke', { bot: String(d.bot_id) }); toast('Removed @' + d.username); await loadPairingStatus(); } })));
          }
          bodyBox.append(h('section', { class: 'section' },
            h('h2', { text: HOST_HEADING }),
            h('p', { class: 'muted', text: tg.host_running
              ? 'On. Your other devices reach this one through @' + tg.host_bot_username + '.'
              : 'Your devices can find this one through Telegram, even from another network. In Telegram, create a bot with @BotFather, turn on Bot-to-Bot Communication Mode for it, then paste its token here.' }),
            tg.error ? h('p', { class: 'error', text: tg.error }) : null,
            h('div', { class: 'field' }, tok),
            h('label', { class: 'toggle' }, allowNew, h('span', { class: 'title', text: 'Let new devices ask to connect' })),
            h('div', { class: 'btn-row', style: 'margin-top:10px' }, startBtn, stopBtn,
              tg.host_running ? button('Check for requests', { size: 'sm', onclick: () => loadPairingStatus() }) : null),
            tg.host_running ? h('div', { class: 'field' }, policy) : null,
            tg.host_running ? h('div', { class: 'input-row' }, addName, addBtn) : null,
            (tg.added_usernames || []).length ? h('ul', { class: 'list', style: 'margin-top:10px' }, ...(tg.added_usernames || []).map((name) =>
              h('li', { class: 'row' },
                h('div', { class: 'body' }, h('div', { class: 'title', text: '@' + name }), h('div', { class: 'meta', text: 'Added by you, not connected yet' })),
                button('Remove', { kind: 'danger', size: 'sm', onclick: async () => { await api('telegram-host-revoke', { bot: name }); await loadPairingStatus(); } })))) : null,
            (tg.pending_requests || []).length ? requestList : null,
            (tg.enrolled_devices || []).length ? enrolledList : null,
            advanced(h('div', { class: 'field' }, apiBase))));
        }
        if (canClient) {
          const cTok = h('input', { class: 'input', type: 'password', 'aria-label': 'Bot token this device connects with', placeholder: tg.client_token_set ? 'Bot token saved' : 'Bot token from @BotFather' });
          const cTarget = h('input', { class: 'input', value: tg.client_target_bot || '', 'aria-label': 'Bot name of the other device', placeholder: 'Its bot, for example @my_computer_bot' });
          const cPw = h('input', { class: 'input', type: 'password', 'aria-label': 'Password of the other device', placeholder: 'Password of the other device' });
          const cCode = h('input', { class: 'input', 'aria-label': CODE_PLACEHOLDER, placeholder: CODE_PLACEHOLDER });
          const cMode = h('select', { class: 'input', 'aria-label': 'What the other device asks for' },
            h('option', { value: 'secure_professional' }, 'Password and 6-digit code (Secure Professional)'),
            h('option', { value: 'secure' }, 'Password (Secure)'),
            h('option', { value: 'normal' }, 'No password (Normal)'));
          const pingBtn = button('See if it answers', { size: 'sm' });
          const connBtn = button('Connect', { kind: 'primary', size: 'sm' });
          pingBtn.onclick = () => busy(pingBtn, async () => {
            try {
              const p = await api('telegram-client-ping', { device_bot_token: cTok.value || undefined, target_bot: cTarget.value });
              toast('@' + p.host_username + ' answered. ' + (p.enrolled ? 'This device is approved.' : p.approval_required ? 'Approve this device on the other one first.' : 'You can connect now.'));
            } catch (e) { toast(e.message, { error: true }); }
          });
          connBtn.onclick = () => busy(connBtn, async () => {
            try {
              if (cMode.value === 'secure_professional' && !ownerReady(cPw, cCode)) return;
              const r = await api('telegram-client-connect', { device_bot_token: cTok.value || undefined, target_bot: cTarget.value, password: cPw.value, code: cCode.value, security_mode: cMode.value, tier: 'a' });
              toast('Connected with Telegram Link.');
              await refresh(true);
              go('/c/' + encodeURIComponent(r.conversation));
            } catch (e) { toast(e.message, { error: true }); }
          });
          bodyBox.append(h('section', { class: 'section' },
            h('h2', { text: JOIN_HEADING }),
            h('p', { class: 'muted', text: 'Find your AutoYou server or another device through Telegram, even on another network. This device needs its own Telegram bot for this' + (canHost ? ', not the one above' : '') + '.' }),
            h('div', { class: 'field' }, cTok),
            h('div', { class: 'input-row' }, cTarget, cMode),
            h('div', { class: 'input-row', style: 'margin-top:8px' }, cPw, cCode),
            h('div', { class: 'btn-row', style: 'margin-top:10px' }, pingBtn, connBtn)));
        }
      } else if (pairingTab === 'local') {
        const lp = ps.local_pair || {};
        if (canHost) {
          const bind = h('input', { class: 'input', value: lp.bind || '0.0.0.0:0', 'aria-label': 'Address and port to use' });
          const toggle = button(lp.host_running ? 'Restart' : 'Turn on', { kind: 'primary', size: 'sm' });
          const stop = lp.host_running ? button('Turn off', { kind: 'danger', size: 'sm' }) : null;
          toggle.onclick = () => busy(toggle, async () => {
            try { await api('local-pair-host', { enabled: true, bind: bind.value }); toast('Local Pair is on.'); await loadPairingStatus(); }
            catch (e) { toast(e.message, { error: true }); }
          });
          if (stop) stop.onclick = () => busy(stop, async () => {
            try { await api('local-pair-host', { enabled: false }); toast('Local Pair is off.'); await loadPairingStatus(); }
            catch (e) { toast(e.message, { error: true }); }
          });
          bodyBox.append(h('section', { class: 'section' },
            h('h2', { text: HOST_HEADING }),
            h('p', { class: 'muted', text: open ? 'Local Pair needs a password. Choose one above and select Save first.' : lp.host_running ? localPairText(lp.host_url || '') : passwordMissing ? 'Devices on the same network can connect after you set a password above.' : 'Devices on the same network can connect with the password above.' }),
            h('div', { class: 'btn-row', style: 'margin-top:12px' }, toggle, stop),
            advanced(h('div', { class: 'field' }, bind,
              h('span', { class: 'hint', text: 'The address and port this device uses for Local Pair. 0.0.0.0 means every network it is on, and port 0 means any free port.' })))));
        }
        if (canClient) {
          const url = h('input', { class: 'input', 'aria-label': 'Address of the other device', placeholder: 'Its address, for example http://192.168.1.25:8001' });
          const pw = h('input', { class: 'input', type: 'password', 'aria-label': 'Password of the other device', placeholder: 'Password of the other device' });
          const code = ownerCodeField();
          const conn = button('Connect', { kind: 'primary', size: 'sm' });
          conn.onclick = () => busy(conn, async () => {
            try {
              if (!ownerReady(pw, code)) return;
              const r = await api('local-pair-connect', { url: url.value, password: pw.value, code: code.value, security_mode: 'secure_professional' });
              toast('Connected with Local Pair.');
              await refresh(true);
              go('/c/' + encodeURIComponent(r.conversation));
            } catch (e) { toast(e.message, { error: true }); }
          });
          bodyBox.append(h('section', { class: 'section' },
            h('h2', { text: JOIN_HEADING }),
            h('p', { class: 'muted', text: 'Use this when both devices are on the same network.' }),
            h('div', { class: 'field' }, url),
            h('div', { class: 'input-row' }, pw, code),
            h('div', { class: 'btn-row', style: 'margin-top:10px' }, conn)));
        }
      } else if (pairingTab === 'autopair') {
        if (canHost) {
          const inCmd = h('textarea', { class: 'input', rows: '3', 'aria-label': 'Text from the other device', placeholder: 'Paste the text from the other device (it starts with /autopair)' });
          const outCmd = h('textarea', { class: 'input', rows: '3', readonly: true, 'aria-label': 'Your reply', placeholder: 'Your reply appears here' });
          const handleBtn = button('Make reply', { kind: 'primary', size: 'sm' });
          const copyOut = button('Copy reply', { size: 'sm', iconName: 'copy', onclick: () => copy(outCmd.value, 'Reply') });
          copyOut.disabled = handleBtn.disabled = true;
          inCmd.oninput = () => {
            outCmd.value = '';
            copyOut.disabled = true;
            handleBtn.disabled = passwordMissing || !inCmd.value.trim();
          };
          handleBtn.onclick = () => busy(handleBtn, async () => {
            inCmd.readOnly = true;
            try {
              const r = await api('autopair-host-handle', { command: inCmd.value });
              outCmd.value = r.reply || '';
              copyOut.disabled = !outCmd.value;
              inCmd.value = '';
              toast('Reply ready. Copy it back to the other device.');
            } catch (e) { toast(e.message, { error: true }); }
            finally { inCmd.readOnly = false; }
          }).finally(() => { handleBtn.disabled = !inCmd.value.trim(); });
          bodyBox.append(h('section', { class: 'section' },
            h('h2', { text: HOST_HEADING }),
            h('p', { class: 'muted', text: 'Connect by copying text between the two devices, for example in a chat or email. Paste what the other device gives you, then send your reply back.' }),
            h('div', { class: 'field' }, inCmd),
            h('div', { class: 'btn-row', style: 'margin:8px 0' }, handleBtn, copyOut),
            h('div', { class: 'field' }, outCmd)));
        }
        if (canClient) {
          const pw = h('input', { class: 'input', type: 'password', 'aria-label': 'Password of the other device, empty if it has none', placeholder: 'Password (empty if it has none)' });
          const code = h('input', { class: 'input', 'aria-label': CODE_PLACEHOLDER, placeholder: CODE_PLACEHOLDER });
          const pasteIn = h('textarea', { class: 'input', rows: '3', 'aria-label': 'Reply from the other device', placeholder: 'Paste the reply from the other device here' });
          const genOut = h('textarea', { class: 'input', rows: '3', readonly: true, 'aria-label': 'Text to send', placeholder: 'The text to send to the other device appears here' });
          const step1 = button('1. Make first text', { size: 'sm' });
          const step2 = button('2. Make second text', { kind: 'primary', size: 'sm' });
          const step3 = button('3. Connect', { kind: 'primary', size: 'sm' });
          const copyGen = button('Copy text', { size: 'sm', iconName: 'copy', onclick: () => copy(genOut.value, 'Text') });
          const reset = button('Start over', { size: 'sm' });
          const noPassword = h('input', { type: 'checkbox' });
          const openOption = h('label', { class: 'pair-open-choice' }, noPassword, ' The other device has no password');
          const hint = h('p', { class: 'muted', role: 'status' });
          let working = false;
          const sync = () => {
            const stage = manualPair?.stage || 'start';
            const answer = pasteIn.value.trim();
            const open = noPassword.checked;
            noPassword.disabled = working || stage !== 'start';
            pw.disabled = code.disabled = working || open || stage !== 'start';
            pasteIn.disabled = working || stage === 'start';
            step1.disabled = working || open || stage !== 'start' || !pw.value;
            step2.disabled = working || (stage === 'start' ? !open : stage !== 'first' || !answer);
            step3.disabled = working || stage !== 'second' || !answer;
            copyGen.disabled = working || !manualPair;
            reset.disabled = working;
            reset.hidden = !manualPair;
            genOut.value = manualPair?.command || '';
            hint.textContent = stage === 'first' ? 'Send the first text. Paste the reply below to make the second text.'
              : stage === 'second' ? 'Send this text. Paste the new reply below, then select Connect.'
              : 'Enter the other device\'s password to start with step 1. Only skip to step 2 if it has no password.';
          };
          const run = async (btn, action) => {
            if (working || btn.disabled) return;
            working = true;
            sync();
            try { await busy(btn, action); }
            catch (e) { toast(e.message, { error: true }); }
            finally { working = false; sync(); }
          };
          const advance = (stage, command) => {
            manualPair = stage ? { stage, command } : null;
            pw.value = code.value = pasteIn.value = '';
          };
          noPassword.onchange = () => {
            if (noPassword.checked) pw.value = code.value = '';
            sync();
          };
          pw.oninput = code.oninput = pasteIn.oninput = sync;
          reset.onclick = () => run(reset, async () => {
            await api('autopair-client-cancel');
            noPassword.checked = false;
            advance(null);
          });
          step1.onclick = () => run(step1, async () => {
            const r = await api('autopair-client-hello', { password: pw.value, code: code.value });
            advance('first', r.command);
          });
          step2.onclick = () => run(step2, async () => {
            const r = await api('autopair-client-offer', manualPair
              ? { hello_answer: pasteIn.value }
              : { security_mode: 'normal', start_direct: true });
            advance('second', r.command);
          });
          step3.onclick = () => run(step3, async () => {
            const r = await api('autopair-client-complete', { answer: pasteIn.value });
            advance(null);
            toast('Connected with Auto Pair.');
            await refresh(true);
            go('/c/' + encodeURIComponent(r.conversation));
          });
          sync();
          bodyBox.append(h('section', { class: 'section' },
            h('h2', { text: JOIN_HEADING }),
            hint, openOption,
            h('div', { class: 'input-row', style: 'margin-top:12px' }, pw, code),
            h('div', { class: 'btn-row', style: 'margin:8px 0' }, step1, step2, step3, copyGen, reset),
            h('div', { class: 'field' }, genOut),
            h('div', { class: 'field' }, pasteIn)));
        }
      } else if (pairingTab === 'cloud') {
        const cp = ps.cloud_pair || {};
        if (canClient) {
          const signInText = h('p', { class: 'muted', role: 'status', 'aria-live': 'polite' });
          const signInError = h('p', { class: 'banner danger', role: 'alert' });
          const providerStatus = h('p', { class: 'hint', role: 'status', text: 'Checking available sign-in options...' });
          const signInButtons = [];
          let availableProviders = new Set();
          let currentCloud = cp;
          const sid = h('input', { class: 'input', 'aria-label': 'Cloud computer ID', placeholder: '15-character cloud computer ID', maxlength: '15', autocomplete: 'off' });
          const computer = h('select', { class: 'input', 'aria-label': 'Cloud computer' }, h('option', { value: '', text: 'Enter a computer ID' }));
          const computerStatus = h('p', { class: 'hint', role: 'status' });
          const pw = h('input', { class: 'input', type: 'password', 'aria-label': 'Password of the other device', placeholder: 'Password of the other device' });
          const code = ownerCodeField();
          const conn = button('Connect', { kind: 'primary', size: 'sm' });
          const computers = new Map();
          let directoryAccount = null;
          const syncComputer = () => {
            const selected = computers.get(computer.value);
            if (selected) sid.value = selected.id;
            sid.disabled = Boolean(selected);
            pw.disabled = code.disabled = Boolean(selected?.grant);
            if (selected?.grant) { pw.value = ''; code.value = ''; }
            conn.disabled = !currentCloud.signed_in || Boolean(currentCloud.login_pending);
          };
          computer.onchange = syncComputer;
          const loadComputers = async (cloud) => {
            const account = cloud.signed_in ? (cloud.client_device_id || 'registering') : '';
            if (directoryAccount === account) return;
            directoryAccount = account;
            computers.clear();
            computer.replaceChildren(h('option', { value: '', text: 'Enter a computer ID' }));
            syncComputer();
            if (!account) { computerStatus.textContent = 'Sign in to list your computers and computers shared with you.'; return; }
            computerStatus.textContent = 'Loading computers...';
            const [own, shared] = await Promise.allSettled([api('cloud-devices'), api('cloud-shared-devices')]);
            if (!computer.isConnected || directoryAccount !== account) return;
            const addComputer = (entry, sharedWithMe) => {
              const id = sharedWithMe ? entry.server_device_id : entry.id;
              if (!/^[a-z0-9]{15}$/.test(id || '')) return;
              if (sharedWithMe && (entry.status !== 'active' || !entry.setup_ready || !entry.is_active)) return;
              const key = (sharedWithMe ? 'shared:' : 'own:') + id;
              computers.set(key, { id, grant: sharedWithMe ? entry.id : undefined });
              const label = (sharedWithMe ? entry.server_name : entry.name) || 'Computer';
              computer.append(h('option', { value: key, text: label + (sharedWithMe ? ' (shared with you)' : ' (your computer)') }));
            };
            if (own.status === 'fulfilled') for (const entry of own.value.items || []) {
              if (entry.type === 'server' && entry.is_active !== false) addComputer(entry, false);
            }
            if (shared.status === 'fulfilled') for (const entry of shared.value.granted_to_me || []) addComputer(entry, true);
            computerStatus.textContent = [own, shared].some(result => result.status === 'rejected')
              ? [own, shared].filter(result => result.status === 'rejected').map(result => result.reason.message).join(' ')
              : computers.size ? 'Choose a computer. Shared access is checked through your account and needs no password or sharing ID.'
                : 'No available computers. Link a computer in your AutoYou account, or ask its owner to share it with you.';
          };
          const signOut = button('Sign out', { kind: 'danger', size: 'sm', onclick: async () => {
            const cancelled = pairingStatusCache?.cloud_pair?.login_pending && !pairingStatusCache?.cloud_pair?.signed_in;
            try { await api('cloud-logout'); await refreshCloudSignIn(); toast(cancelled ? 'Sign-in cancelled.' : 'Signed out.'); }
            catch (e) { toast(e.message, { error: true }); }
          } });
          const oauthRow = h('div', { class: 'btn-row oauth-row', style: 'margin-top:8px' },
            ...[['google', 'Google'], ['apple', 'Apple'], ['github', 'GitHub']].map(([prov, label]) => {
              const signIn = button('Sign in with ' + label, {
                disabled: true,
                onclick: async () => {
                  // Browsers require the new tab to be opened during the click,
                  // before provider discovery and native handoff requests finish.
                  const popup = TAURI ? null : window.open('about:blank', '_blank');
                  if (!TAURI && !popup) { toast('Allow popups for this page, then try signing in again.', { error: true }); return; }
                  if (popup) popup.opener = null;
                  try {
                    const r = await api('cloud-oauth-start', { provider: prov });
                    await refreshCloudSignIn();
                    if (TAURI) await openUrl(r.authorize_url);
                    else popup.location.replace(r.authorize_url);
                    toast('Finish sign-in in your browser.');
                  } catch (e) { if (popup) popup.close(); toast(e.message, { error: true }); }
                },
              });
              signIn.classList.add('oauth-button', 'oauth-' + prov);
              signIn.dataset.provider = prov;
              if (prov === 'github') signIn.prepend(h('img', { src: 'oauth-github.svg', alt: '', 'aria-hidden': 'true', width: '20', height: '20' }));
              else {
                signIn.setAttribute('aria-label', 'Sign in with ' + label);
                signIn.replaceChildren(h('img', { src: 'oauth-' + prov + (prov === 'apple' ? '.png' : '.svg'), alt: '', 'aria-hidden': 'true', width: '180', height: '40' }));
              }
              signInButtons.push(signIn);
              return signIn;
            }), signOut);
          cloudSignInView = { element: oauthRow, error: signInError, update: (cloud) => {
            currentCloud = cloud;
            signInText.textContent = cloud.login_pending
              ? 'Finish sign-in in your browser. This page will update when it is ready.'
              : cloud.signed_in
                ? 'Signed in' + (cloud.email ? ' as ' + cloud.email : '') + '. Choose a computer below.'
                : 'Sign in to your AutoYou account at ' + (cloud.base_url || 'https://app.autoyou.me').replace(/^https:\/\//, '') + ' to reach your devices on other networks.';
            signInError.textContent = cloud.login_error || '';
            signInError.style.display = cloud.login_error ? '' : 'none';
            for (const signIn of signInButtons) {
              signIn.disabled = Boolean(cloud.login_pending) || !availableProviders.has(signIn.dataset.provider);
              signIn.hidden = Boolean(cloud.signed_in && cloud.client_device_id);
            }
            providerStatus.hidden = Boolean(cloud.signed_in && cloud.client_device_id);
            signOut.textContent = cloud.signed_in ? 'Sign out' : 'Cancel sign-in';
            signOut.style.display = cloud.signed_in || cloud.login_pending ? '' : 'none';
            syncComputer();
            loadComputers(cloud);
          } };
          cloudSignInView.update(cp);
          const view = cloudSignInView;
          api('cloud-oauth-providers').then(result => {
            if (cloudSignInView !== view) return;
            availableProviders = new Set((result.providers || []).filter(p => p.enabled === true && ['google', 'apple', 'github'].includes(p.provider)).map(p => p.provider));
            providerStatus.textContent = availableProviders.size ? '' : 'No sign-in options are available from your AutoYou account service. Refresh to try again.';
            view.update(currentCloud);
          }).catch(error => {
            if (cloudSignInView === view) providerStatus.textContent = error.message;
          });
          conn.onclick = () => busy(conn, async () => {
            try {
              if (!/^[a-z0-9]{15}$/.test(sid.value.trim())) { toast('Enter the 15-character computer ID from your AutoYou account.', { error: true }); sid.focus(); return; }
              const grant = computers.get(computer.value)?.grant;
              if (!grant && !ownerReady(pw, code)) return;
              const r = await api('cloud-pair-connect', { server_device_id: sid.value.trim(), grant_id: grant, password: grant ? '' : pw.value, code: grant ? '' : code.value, security_mode: grant ? 'secure' : 'secure_professional', tier: 'a' });
              toast('Connected with Cloud Pair.');
              await refresh(true);
              go('/c/' + encodeURIComponent(r.conversation));
            } catch (e) { toast(e.message, { error: true }); }
          });
          bodyBox.append(h('section', { class: 'section' },
            h('h2', { text: JOIN_HEADING }),
            signInText, signInError,
            oauthRow, providerStatus,
            h('div', { class: 'field', style: 'margin-top:12px' }, h('label', { text: 'Computer' }, computer), computerStatus),
            h('div', { class: 'field' }, sid, h('span', { class: 'hint', text: 'Use a computer ID from your AutoYou account. The Connect device ID in Settings and phone or browser IDs do not work here.' })),
            h('div', { class: 'input-row', style: 'margin-top:8px' }, pw, code),
            h('div', { class: 'btn-row', style: 'margin-top:10px' }, conn)));
        }
        if (canHost) {
          const hSid = h('input', { class: 'input', value: cp.host_server_id || '', 'aria-label': 'Device ID of this device', placeholder: 'Device ID of this device' });
          const hTok = h('input', { class: 'input', type: 'password', 'aria-label': 'Server token of this device', placeholder: 'Server token of this device' });
          const start = button(cp.host_running ? 'Restart' : 'Turn on', { kind: 'primary', size: 'sm' });
          const stop = cp.host_running ? button('Turn off', { kind: 'danger', size: 'sm' }) : null;
          start.onclick = () => busy(start, async () => {
            try { await api('cloud-host-configure', { enabled: true, server_id: hSid.value, server_token: hTok.value || undefined }); toast('Cloud Pair is on.'); await loadPairingStatus(); }
            catch (e) { toast(e.message, { error: true }); }
          });
          if (stop) stop.onclick = () => busy(stop, async () => {
            try { await api('cloud-host-configure', { enabled: false }); toast('Cloud Pair is off.'); await loadPairingStatus(); }
            catch (e) { toast(e.message, { error: true }); }
          });
          bodyBox.append(h('section', { class: 'section' },
            h('h2', { text: HOST_HEADING }),
            h('p', { class: 'muted', text: cp.host_connected
              ? 'On. Your devices can reach this one through your AutoYou account.'
              : cp.host_running ? 'On, but not connected to your AutoYou account yet.'
                : 'Advanced: enter server credentials registered for this Connect installation. Do not copy credentials from another computer.' }),
            h('p', { class: 'hint', text: 'Connect hosting accepts the device password. Account-based shared access to a Connect host is not supported. Use an invite link to share this Connect device.' }),
            h('div', { class: 'input-row', style: 'margin-top:12px' }, hSid, hTok),
            h('div', { class: 'btn-row', style: 'margin-top:10px' }, start, stop)));
        }
      } else if (pairingTab === 'bluetooth') {
        const bp = ps.bluetooth_pair || {};
        if (canHost) {
          const adv = h('input', { class: 'input', value: bp.advertised_name || '', 'aria-label': 'Name other devices see', placeholder: 'Name other devices see, for example Studio computer' });
          const start = button(bp.host_running ? 'Restart' : 'Turn on', { kind: 'primary', size: 'sm' });
          const stop = bp.host_running ? button('Turn off', { kind: 'danger', size: 'sm' }) : null;
          start.onclick = () => busy(start, async () => {
            try { const r = await api('ble-host-configure', { enabled: true, name: adv.value || undefined }); toast('Bluetooth Pair is on as ' + r.advertised_name + '.'); await loadPairingStatus(); }
            catch (e) { toast(e.message, { error: true }); }
          });
          if (stop) stop.onclick = () => busy(stop, async () => {
            try { await api('ble-host-configure', { enabled: false }); toast('Bluetooth Pair is off.'); await loadPairingStatus(); }
            catch (e) { toast(e.message, { error: true }); }
          });
          bodyBox.append(h('section', { class: 'section' },
            h('h2', { text: HOST_HEADING }),
            h('p', { class: 'muted', text: bp.host_running ? 'On. Nearby devices see this one as ' + bp.advertised_name + '.' : open ? 'Nearby devices can find this one over Bluetooth and connect without a password.' : passwordMissing ? 'Nearby devices can find this one over Bluetooth and connect after you set a password above.' : 'Nearby devices can find this one over Bluetooth and connect with the password above.' }),
            bp.error ? h('p', { class: 'error', text: bp.error }) : null,
            h('div', { class: 'input-row', style: 'margin-top:12px' }, adv, start, stop)));
        }
        if (canClient) {
          const targetId = h('input', { class: 'input', 'aria-label': 'Device to connect to', placeholder: 'Find and select a device' });
          const pw = h('input', { class: 'input', type: 'password', 'aria-label': 'Password of the other device', placeholder: 'Password of the other device' });
          const code = ownerCodeField();
          const scanList = h('ul', { class: 'list', style: 'margin-top:8px' });
          const scanBtn = button('Find nearby devices', { size: 'sm' });
          const connBtn = button('Connect', { kind: 'primary', size: 'sm' });
          scanBtn.onclick = () => busy(scanBtn, async () => {
            try {
              const r = await api('ble-scan', { seconds: 4 });
              scanList.replaceChildren();
              if (!(r.targets || []).length) scanList.append(h('li', { class: 'list-empty', text: 'No devices found nearby. Check that Bluetooth Pair is turned on there.' }));
              for (const t of r.targets || []) {
                scanList.append(h('li', { class: 'row' },
                  h('div', { class: 'body' }, h('div', { class: 'title', text: t.name }), h('div', { class: 'meta', text: (t.rssi != null ? signalText(t.rssi) : 'Nearby') + ' · ID ' + String(t.id).slice(0, 8) })),
                  button('Select', { size: 'sm', onclick: () => { targetId.value = t.id; } })));
              }
            } catch (e) { toast(e.message, { error: true }); }
          });
          connBtn.onclick = () => busy(connBtn, async () => {
            try {
              if (!ownerReady(pw, code)) return;
              const r = await api('ble-pair-connect', { target_id: targetId.value, password: pw.value, code: code.value, security_mode: 'secure_professional', tier: 'a' });
              toast('Connected with Bluetooth Pair.');
              await refresh(true);
              go('/c/' + encodeURIComponent(r.conversation));
            } catch (e) { toast(e.message, { error: true }); }
          });
          bodyBox.append(h('section', { class: 'section' },
            h('h2', { text: JOIN_HEADING }),
            h('p', { class: 'muted', text: 'Use this when the other device is next to you.' }),
            h('div', { class: 'input-row', style: 'margin-top:12px' }, targetId, scanBtn),
            scanList,
            h('div', { class: 'input-row', style: 'margin-top:8px' }, pw, code),
            h('div', { class: 'btn-row', style: 'margin-top:10px' }, connBtn)));
        }
      }
    };

    const loadPairingStatus = async () => {
      try {
        pairingStatusCache = await api('pairing-status');
        drawTabBody();
      } catch (e) { toast(e.message, { error: true }); }
    };
    refreshBtn.onclick = () => busy(refreshBtn, loadPairingStatus);
    drawTabs();
    const more = h('details', { class: 'pair-more', open: pairingExpanded },
      h('summary', {}, h('span', { text: 'More ways to connect' }),
        h('span', { class: 'muted', text: 'Peer Link, agent invites and other AutoYou apps' })),
      h('div', { class: 'pair-tools' }, tabBar, refreshBtn), bodyBox);
    more.addEventListener('toggle', () => {
      if (!more.isConnected) return;
      pairingExpanded = more.open;
      if (more.open && !bodyBox.childElementCount) loadPairingStatus();
    });
    // Reuse the same mode panel and status request as the keyboard-accessible tab list.
    // A shortcut never sends an invitation, changes the sharing role or starts a call.
    const showMode = (id) => {
      if (!tabs.some(([key]) => key === id)) return;
      const changed = pairingTab !== id;
      pairingTab = id;
      drawTabs();
      if (changed && bodyBox.childElementCount) drawTabBody();
      more.open = true;
      tabBar.querySelector('[aria-selected="true"]')?.focus();
      more.scrollIntoView({ block: 'nearest' });
    };
    if (canJoin) shortcuts.append(button('Pair on this network', {
      iconName: 'server', kind: 'primary', onclick: () => showMode('local'),
    }));
    shortcuts.append(button('Peer Link', { iconName: 'link', onclick: () => showMode('peer_link') }),
      button('Personal Agents', { iconName: 'agent', onclick: () => go('/agents') }));
    if (hostsSpace()) shortcuts.append(button('Your space', {
      iconName: 'chat', onclick: () => go('/c/' + encodeURIComponent(MY_SPACE)),
    }));
    if (!platform.store && canJoin) shortcuts.append(button('AutoYou Cloud', { onclick: () => showMode('cloud') }));
    page.append(more);
    main.append(page);
    if (more.open) { drawTabBody(); loadPairingStatus(); }
  }

  // ----- Personal Agents -----
  const LOCAL_MODEL = 'connect_local_model';
  const noOllamaModels = 'No compatible local models found. Check that Ollama has a GGUF or Safetensors chat model on this port.';
  let agentsTab = 'shares';
  let agentsSearch = '';
  let papFullCache = null;
  // One short-lived subscription per question. The command's final response
  // remains authoritative even if events are delayed or the peer is older.
  const modelPreviews = new Map();
  async function streamed(command, body, show) {
    const stream_id = crypto.getRandomValues(new Uint32Array(4)).join('-');
    modelPreviews.set(stream_id, show);
    try { return await api(command, { ...body, stream_id }); }
    finally { modelPreviews.delete(stream_id); }
  }

  function inferenceControls(saved) {
    const thinking = h('select', { class: 'input', 'aria-label': 'Thinking' });
    const stream = h('select', { class: 'input', 'aria-label': 'Stream replies' },
      h('option', { value: 'on' }, 'As generated'), h('option', { value: 'off' }, 'All at once'));
    stream.value = !saved || saved.stream ? 'on' : 'off';
    const thinkField = h('label', { class: 'pa-field' }, 'Thinking', thinking);
    const note = h('p', { class: 'hint' });
    const node = h('div', { class: 'inference-options', hidden: true }, thinkField,
      h('label', { class: 'pa-field' }, 'Stream replies', stream), note);
    let generation = 0;
    const refresh = async (model, port, provider = 'ollama') => {
      const n = ++generation;
      node.hidden = !model;
      note.textContent = '';
      if (!model) return;
      const same = saved && saved.name === model.name && saved.digest === model.digest && saved.port === port;
      const llama = provider === 'llama';
      const pref = same ? saved.think ?? (llama ? 'auto' : false) : 'auto';
      thinking.replaceChildren(h('option', { value: 'auto' }, 'Auto'), h('option', { value: 'off' }, 'Off'));
      if (pref === true || llama) thinking.append(h('option', { value: 'on' }, 'On'));
      if (typeof pref === 'string' && pref !== 'auto') thinking.append(h('option', { value: 'level-' + pref }, pref));
      thinking.value = pref === false ? 'off' : pref === true ? 'on' : pref === 'auto' ? 'auto' : 'level-' + pref;
      thinking.disabled = !llama;
      if (llama) {
        note.textContent = 'Auto uses the llama.cpp template default. On and Off need a compatible model template.';
        return;
      }
      note.textContent = 'Checking thinking support…';
      try {
        const info = await api('pap-local-options', { model: { name: model.name, digest: model.digest, port } });
        if (n !== generation) return;
        if (info.thinking) {
          const selected = thinking.value;
          thinking.options.length = 2;
          thinking.append(h('option', { value: 'on' }, 'On'));
          for (const level of info.levels) thinking.append(h('option', { value: 'level-' + level }, level));
          thinking.value = selected;
          if (!thinking.value) thinking.value = 'auto';
          thinking.disabled = false;
          note.textContent = 'Auto enables thinking when supported. Some models use their lowest setting for Off.';
        } else {
          thinking.value = 'off';
          note.textContent = 'This model does not report thinking support.';
        }
      } catch (err) {
        if (n === generation) note.textContent = err.message;
      }
    };
    function values() {
      const opts = { stream: stream.value === 'on' };
      const v = thinking.value;
      opts.think = v.startsWith('level-') ? v.slice(6) : v === 'auto' ? v : v === 'on';
      return opts;
    }
    return { node, refresh, values };
  }

  const personal = window.createPersonalAgents({ noOllamaModels, inferenceControls, streamed, h, button, icon, busy, dialog, dialogHead, confirmDialog,
    api, toast, avatar, plural, formatBytes, connections, refresh, go, getPeers: () => papFullCache?.offline_peers || [] });
  let lastOfflineInvite = null;
  // A request to another device that its owner still has to approve: { id, retry }.
  let waitingPapRequest = null;
  // The last answer and tester inputs, kept because the page is drawn again whenever something changes.
  let papResultText = '';
  let papTestPeerId = '';
  let papTestAgent = '';
  let papTestPrompt = '';

  const APPROVAL_STATUS_LABELS = {
    pending: 'waiting for you',
    approved: 'approved',
    declined: 'declined',
    used: 'approved and used',
    expired: 'expired',
    failed: 'did not go through',
    waiting_for_company: 'approved, waiting for the other device',
    declined_by_company: 'declined by the other device',
  };
  const TIER_LABELS = {
    public_safe: 'Low risk',
    personal_scoped: 'Personal data',
    high_risk_gated: 'High risk',
    never_shareable: 'Never shared',
  };
  const ACCESS_MODE_LABELS = {
    read_only: 'Can only read',
    ask_before_write: 'Ask me before changes',
    ask_every_call: 'Ask me every time',
  };
  const INTENT_TEXT = { read: 'Look something up', write: 'Make a change' };
  const TERM_LABELS = {
    agent_name: 'Agent', request: 'Request', prompt_preview: 'Request', safety_tier: 'Risk', access_mode: 'Your setting',
    intent: 'Wants to', caller: 'Asked by', peer_id: 'Device ID', offline_paired: 'Paired with this device',
  };
  const DECISION_TEXT = {
    allowed: 'Allowed', denied: 'Not allowed', blocked: 'Blocked', rate_limited: 'Too many requests', failed: 'Failed', approval_required: 'Asked you',
  };
  const REASON_TEXT = {
    missing_pap_scope: 'The device may not use agents',
    prompt_too_long: 'The request was too long',
    never_shareable: 'This agent is never shared',
    agent_not_shared: 'You don\'t share this agent',
    peer_revoked: 'You removed this device',
    offline_grant_scope_denied: 'You haven\'t allowed this agent for the device',
    read_only_agent_share: 'This agent can only read',
    no_connected_server: 'No AutoYou server was connected',
    too_many_pending_approvals: 'Too many requests were already waiting for you',
    approval_declined: 'You declined it',
    approval_already_used: 'The approval was already used',
    agent_failed: 'The agent could not finish',
    agent_timeout: 'The agent took too long',
    agent_unavailable: 'The agent was not available',
    agent_blocked_by_safety_policy: 'This agent is never shared',
    rate_limit_exceeded: 'Too many requests in a short time',
    invalid_agent_name: 'There is no agent with that name',
    pairing_required: 'The device had no agent invite',
    offline_pairing_required: 'The device had no agent invite',
    unauthorized: 'The device may not use this agent',
    client_not_allowlisted: 'The device may not use this agent',
    insufficient_scope: 'The device may not use this agent',
    approval_required: 'It needed your approval',
  };
  // Why another device or server did not answer a request from this one. Some of them send only a code.
  const NOT_PERMITTED = 'This device may not use that agent. Ask the owner of the other device to allow it.';
  const NEEDS_AGENT_INVITE = 'That agent needs an agent invite. Ask the owner of the other device for one.';
  const REQUEST_ERROR_TEXT = {
    server_error: 'The server could not do it. Try again.',
    agent_unavailable: 'The other device can\'t run that agent right now.',
    agent_timeout: 'The agent took too long. Try again.',
    agent_failed: 'The agent could not finish. Try again.',
    agent_not_shared: 'The other device isn\'t sharing that agent. Ask its owner to share it.',
    agent_blocked_by_safety_policy: 'That agent is never shared.',
    read_only_agent_share: 'That agent can only look things up for this device.',
    offline_pairing_required: NEEDS_AGENT_INVITE,
    pairing_required: NEEDS_AGENT_INVITE,
    unauthorized: NOT_PERMITTED,
    client_not_allowlisted: NOT_PERMITTED,
    insufficient_scope: NOT_PERMITTED,
    offline_grant_scope_denied: NOT_PERMITTED,
    rate_limit_exceeded: 'Too many requests. Wait a little, then try again.',
    prompt_too_long: 'That request is too long. Shorten it, then try again.',
    invalid_agent_name: 'That isn\'t an agent\'s name. Choose an agent that the other device shares.',
    approval_required: 'The owner of the other device has to approve it first.',
  };

  /** The agent's everyday name. Ids such as notes_agent stay inside the app. */
  function agentName(id) {
    if (id === LOCAL_MODEL) return 'Local AI';
    if (personal.isShared({ agent_name: id })) {
      const offer = papFullCache?.offline_peers?.flatMap((p) => p.advertised_agents || []).find((a) => a.agent_name === id);
      return offer?.display_name || 'Personal agent';
    }
    const known = ((papFullCache && papFullCache.agents) || []).find((a) => a.agent_name === id);
    return ((known && known.display_name) || sentence(String(id || '').replace(/_agent$/, ''))).replace(/ agent$/i, '');
  }
  function agentNames(ids) { return (ids || []).map(agentName).join(', '); }
  /** Short enough to read aloud and compare on both devices. */
  function securityCode(fingerprint) { return String(fingerprint || '').slice(0, 12).replace(/(.{4})(?=.)/g, '$1 ') || '—'; }

  function termText(key, value) {
    if (key === 'agent_name') return agentName(value);
    if (key === 'safety_tier') return TIER_LABELS[value] || sentence(value);
    if (key === 'access_mode') return ACCESS_MODE_LABELS[value] || sentence(value);
    if (key === 'intent') return INTENT_TEXT[value] || sentence(value);
    if (typeof value === 'boolean') return value ? 'Yes' : 'No';
    return typeof value === 'object' ? JSON.stringify(value) : String(value);
  }

  /** One activity entry in words: what happened, who did it, and why. */
  function activityText(ev, peers) {
    const agent = agentName(ev.agent_name);
    const peer = peers.find((p) => p.peer_id === ev.peer_id);
    const owner = ev.peer_id === 'owner';
    const who = owner ? 'You' : (peer && peer.peer_name) || (String(ev.peer_id).startsWith('server:') ? 'AutoYou server' : 'Another device');
    const titles = {
      kill_switch: 'Paused all shared agents', policy_update: 'Changed sharing for ' + agent, redeem: 'Used an agent invite',
      grant: 'Changed the agents a device may use', revoke: 'Removed a device', approval: 'Answered a request for ' + agent,
    };
    const reason = String(ev.reason || '');
    const share = /^enabled=(\w+) mode=(\w+)/.exec(reason);
    const agents = /(?:^|\s)agents=(.*)$/.exec(reason);
    const retry = /^retry=(\d+)s$/.exec(reason);
    const hidden = /^redactions=(\d+)$/.exec(reason);
    const paused = /^disabled=(\d+)$/.exec(reason);
    // A request this device sent to a server, rather than one it received.
    const sent = ev.interface === 'webrtc-server';
    let why = sent ? (REQUEST_ERROR_TEXT[reason] || '').replace(/\.$/, '') : REASON_TEXT[reason] || '';
    if (share) why = share[1] === 'true' ? 'Shared: ' + (ACCESS_MODE_LABELS[share[2]] || sentence(share[2])) : 'Not shared';
    else if (agents) why = agents[1] && agents[1] !== 'none' ? 'May use ' + agentNames(agents[1].split(',')) : 'May use no agents yet';
    else if (retry) why = 'Can try again after ' + plural(Number(retry[1]), 'second');
    else if (hidden) why = Number(hidden[1]) ? plural(Number(hidden[1]), 'secret') + ' hidden in the answer' : '';
    else if (paused) why = plural(Number(paused[1]), 'agent') + ' paused';
    const asked = titles[ev.intent] ? '' : ev.prompt_preview && 'Asked: ' + ev.prompt_preview;
    return {
      title: titles[ev.intent] || agent + ': ' + (INTENT_TEXT[ev.intent] || sentence(ev.intent)).toLowerCase(),
      badge: ((titles[ev.intent] || sent) && ev.decision === 'allowed' ? 'Done' : sent ? 'No answer' : DECISION_TEXT[ev.decision]) || sentence(APPROVAL_STATUS_LABELS[ev.decision] || ev.decision),
      detail: [sent ? 'You asked ' + (peer && peer.peer_name ? peer.peer_name : 'an AutoYou server') : who, why, asked].filter(Boolean).join(' · '),
    };
  }

  function buildOfflinePapPairingPanel() {
    const wrap = h('div', { class: 'pap-ticket-grid' });
    const pap = (papFullCache || S.pap || {});
    const canHost = S.role !== 'client';

    // Left: create a signed invite (QR code and link)
    const genCard = h('div', { class: 'pap-panel' },
      h('div', { style: 'display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap' },
        h('h2', { style: 'margin:0', text: 'Invite a device to your agents' })),
      h('p', { class: 'muted', style: 'margin:0', text: 'The other device scans the QR code or pastes the link in AutoYou Connect. It can then ask the agents you allow.' }),
      h('div', { class: 'meta', text: 'This device\'s security code: ' + securityCode(pap.host_fingerprint) + '. The other device shows the same code when it checks the invite.' }));

    if (canHost) {
      const ttlSel = h('select', { class: 'input', 'aria-label': 'Invite expiry' },
        h('option', { value: '10', selected: true }, 'Expires in 10 minutes'),
        h('option', { value: '60' }, 'Expires in 1 hour'),
        h('option', { value: '1440' }, 'Expires in 24 hours'));
      const pinIn = h('input', { class: 'input', type: 'password', 'aria-label': 'PIN', placeholder: 'PIN (optional)', maxlength: '32' });
      const singleChk = h('input', { type: 'checkbox', checked: true });
      // The invite also holds a connection link, and that part follows Sharing.
      const linkNote = h('p', { class: 'subtle', style: 'margin:0' });
      const drawLinkNote = () => {
        linkNote.textContent = S.sharing.mode !== 'invite'
          ? 'The time limit covers your agents only. The invite also holds your shareable link, which works until you reset it under Invite.'
          : singleChk.checked ? '' : 'Invite links are single-use, so this can connect one new device. Others need to be connected already.';
      };
      singleChk.onchange = drawLinkNote;
      drawLinkNote();
      const outBox = h('div', {});
      const drawInvite = () => {
        outBox.replaceChildren();
        if (!lastOfflineInvite) return;
        const qr = lastOfflineInvite.qr
          ? h('div', { class: 'qr', 'aria-label': 'QR code for the agent invite' })
          : h('p', { class: 'subtle', text: 'This invitation is too long for one QR code. Copy the link and send it privately.' });
        if (lastOfflineInvite.qr) qr.innerHTML = lastOfflineInvite.qr;
        const linkIn = h('input', { class: 'input', readonly: true, 'aria-label': 'Agent invite link', value: lastOfflineInvite.deep_link || lastOfflineInvite.ticket || '', onfocus: (e) => e.target.select() });
        const sharedDesc = (lastOfflineInvite.allowed_agents || []).length
          ? 'It may use: ' + agentNames(lastOfflineInvite.allowed_agents)
          : 'No agents shared yet. Share one first, then allow it under Devices and questions.';
        outBox.append(qr,
          h('p', { class: 'subtle', style: 'text-align:center;margin:4px 0', text: sharedDesc }),
          h('div', { class: 'input-row' }, linkIn, button('Copy', { kind: 'primary', size: 'sm', iconName: 'copy', onclick: () => copy(linkIn.value, 'Invite') })));
      };
      const genBtn = button('Create invite', { kind: 'primary', iconName: 'qr' });
      genBtn.onclick = () => busy(genBtn, async () => {
        try {
          lastOfflineInvite = await api('pap-invite', {
            minutes: Number(ttlSel.value || 10),
            pin: pinIn.value,
            single_use: singleChk.checked,
            embed_connect_ticket: true,
          });
          pinIn.value = '';
          toast('Invite ready.');
          drawInvite();
        } catch (e) { toast(e.message, { error: true }); }
      });
      drawInvite();
      genCard.append(
        h('div', { class: 'input-row' }, ttlSel, pinIn),
        h('label', { class: 'toggle' }, singleChk, h('span', { class: 'title', text: 'Works only once (recommended)' })),
        linkNote,
        h('div', { class: 'btn-row' }, genBtn),
        outBox);
    } else {
      genCard.append(h('p', { class: 'muted', text: 'This device is set to Join only. To create invites, change its role to Both or Host in Settings.' }));
    }

    // Right: use an invite from another device
    const redeemCard = h('div', { class: 'pap-panel' },
      h('h2', { style: 'margin:0', text: 'Use an invite' }),
      h('p', { class: 'muted', style: 'margin:0', text: 'Paste an agent invite from another AutoYou Connect device. This device connects to it and can then ask the agents its owner allows.' }),
      S.role === 'host' ? h('p', { class: 'muted', style: 'margin:0', text: 'This device is set to Host only, so this works only with a device that is already connected. To use any invite, change its role to Both or Join in Settings.' }) : null);
    const ticketIn = h('textarea', { class: 'input', rows: '3', 'aria-label': 'Agent invite', placeholder: 'Paste the invite here' });
    const pinRedeem = h('input', { class: 'input', type: 'password', 'aria-label': 'PIN', placeholder: 'PIN (if the invite has one)' });
    // Shown only when the other device asks for them.
    const pwRedeem = h('input', { class: 'input hidden', type: 'password', autocomplete: 'off', 'aria-label': 'Password of the other device', placeholder: 'Password of the other device' });
    const codeRedeem = h('input', { class: 'input hidden', autocomplete: 'one-time-code', 'aria-label': '6-digit code from the authenticator app', placeholder: '6-digit code' });
    const prevBox = h('div', {});
    const prevBtn = button('Check invite', { size: 'sm' });
    const redeemBtn = button('Connect', { kind: 'primary', size: 'sm' });
    prevBtn.onclick = () => busy(prevBtn, async () => {
      try {
        const info = await api('pap-preview-ticket', { ticket: ticketIn.value.trim() });
        prevBox.replaceChildren(h('div', { class: 'preview' },
          h('div', { class: 'body' },
            h('div', { class: 'title', text: info.organization_name || 'AutoYou Connect device' }),
            h('div', { class: 'meta', text: 'Security code: ' + securityCode(info.host_fingerprint) }),
            h('div', { class: 'meta', text: 'Agents: ' + (agentNames(info.allowed_agents) || 'none yet') + (info.require_pin ? ' · Needs a PIN' : '') }),
            info.expired ? h('div', { class: 'error', text: 'This invite has expired. Ask for a new one.' }) : null)));
      } catch (e) { prevBox.replaceChildren(h('p', { class: 'error', text: e.message })); }
    });
    redeemBtn.onclick = () => busy(redeemBtn, async () => {
      try {
        const r = await api('pap-redeem-ticket', { ticket: ticketIn.value.trim(), pin: pinRedeem.value, password: pwRedeem.value, code: codeRedeem.value });
        toast(`Connected to ${r.peer_name}. Agents you can use: ${agentNames(r.allowed_agents) || 'none yet'}.`);
        for (const input of [ticketIn, pinRedeem, pwRedeem, codeRedeem]) input.value = '';
        prevBox.replaceChildren();
        await refresh(true);
        if (route.name === 'agents') render();
      } catch (e) {
        if (e.code === 'password_required' || e.code === 'code_required') {
          pwRedeem.classList.remove('hidden');
          if (e.code === 'code_required') codeRedeem.classList.remove('hidden');
          (e.code === 'code_required' ? codeRedeem : pwRedeem).focus();
        }
        toast(e.message, { error: true });
      }
    });
    redeemCard.append(ticketIn, pinRedeem, pwRedeem, codeRedeem, h('div', { class: 'btn-row' }, prevBtn, redeemBtn), prevBox);

    wrap.append(genCard, redeemCard);
    return wrap;
  }

  async function editLocalModel(reload) {
    let model;
    try { ({ model } = await api('pap-local-settings')); }
    catch (err) { toast(err.message, { error: true }); return; }
    dialog((box, d) => {
      const port = h('input', { type: 'number', min: 1024, max: 65535, class: 'input', id: 'ai-port', value: model?.port || 11434 });
      const find = button('Find models', { iconName: 'search' });
      const models = h('select', { class: 'input', id: 'ai-model' });
      const instructions = h('textarea', { class: 'input', id: 'ai-system', maxlength: 2000, rows: 4,
        placeholder: 'For example, explain the answer in three short steps.' });
      instructions.value = model?.instructions || '';
      const status = h('p', { class: 'subtle', role: 'status' });
      const generation = inferenceControls(model);
      models.onchange = () => generation.refresh(choices[Number(models.value)], Number(port.value));
      const save = button('Save model', { kind: 'primary' });
      let choices = [];
      const populate = (items) => {
        choices = items;
        models.replaceChildren(...items.map((item, i) => h('option', { value: String(i), selected: item.name === model?.name }, item.name)));
        models.disabled = save.disabled = !items.length;
        if (!items.length) models.append(h('option', {}, 'Find a local model first'));
        models.onchange();
      };
      populate(model ? [model] : []);
      port.oninput = () => { populate([]); status.textContent = ''; };
      find.onclick = () => busy(find, async () => {
        const requested = Number(port.value);
        populate([]);
        status.textContent = 'Checking Ollama on this computer...';
        try {
          const { models: found } = await api('pap-local-models', { port: requested });
          if (Number(port.value) !== requested) return;
          populate(found);
          status.textContent = found.length ? 'Choose a local chat model.' : noOllamaModels;
        } catch (err) { status.textContent = err.message; }
      });
      save.onclick = () => busy(save, async () => {
        const pick = choices[Number(models.value)];
        if (!pick) return;
        try {
          await api('pap-local-save', { model: { name: pick.name, digest: pick.digest, port: Number(port.value), ...generation.values(), instructions: instructions.value.trim() } });
          d.close(); toast('Local model saved.'); await reload();
        } catch (err) { status.textContent = err.message; }
      });
      const remove = button('Remove model', { kind: 'danger', onclick: async () => {
        if (!await confirmDialog({ title: 'Remove Local AI?', body: 'This clears the saved instructions and stops sharing. The model stays in Ollama.', confirm: 'Remove', danger: true })) return;
        try { await api('pap-local-save', { remove: true }); d.close(); await reload(); }
        catch (err) { status.textContent = err.message; }
      } });
      append(box, [
        dialogHead('Local AI', 'Use a chat model already installed in Ollama on this computer. Only text is sent to the model.', d),
        h('div', { class: 'field' }, h('label', { for: 'ai-port', text: 'Ollama port on 127.0.0.1' }), h('div', { class: 'input-row' }, port, find)),
        h('div', { class: 'field' }, h('label', { for: 'ai-model', text: 'Model' }), models, status), generation.node,
        h('div', { class: 'field' }, h('label', { for: 'ai-system', text: 'System instructions (optional)' }), instructions,
          h('p', { class: 'hint', text: 'Saved on this computer. Leave out secrets. The model may repeat these instructions in an answer.' })),
        h('p', { class: 'subtle', style: 'margin-top:12px', text: model ? 'Changing these settings turns off sharing and clears device access to Local AI.' : 'Saving lets you try the model privately. Sharing starts off.' }),
        h('div', { class: 'dialog-foot' }, model ? remove : null, button('Cancel', { onclick: () => d.close() }), save)
      ]);
    }, { label: 'Local AI' });
  }

  function tryLocalModel() {
    dialog((box, d) => {
      const input = h('textarea', { class: 'input', maxlength: 4000, id: 'ai-question', placeholder: 'What would you like to ask?' });
      const result = h('div', { class: 'model-answer', role: 'status' });
      const ask = button('Ask model', { kind: 'primary', iconName: 'send' });
      ask.onclick = () => busy(ask, async () => {
        if (!input.value.trim()) { input.focus(); return; }
        result.textContent = 'Waiting for the local model...';
        try { result.textContent = (await streamed('pap-local-test', { prompt: input.value.trim() },
          (text) => { result.textContent = text; })).text; }
        catch (err) { result.textContent = err.message; }
      });
      append(box, [dialogHead('Try Local AI', 'Only you see this test. Each question starts a new conversation.', d),
        h('div', { class: 'field' }, h('label', { for: 'ai-question', text: 'Question' }), input),
        h('div', { class: 'dialog-foot' }, ask), result]);
    }, { label: 'Try Local AI' });
  }

  function renderAgents(main) {
    const page = h('div', { class: 'page' });
    const refreshBtn = button('Refresh', { size: 'sm', iconName: 'refresh' });
    const killBtn = button('Pause all shared agents', { kind: 'danger', size: 'sm', iconName: 'shield' });
    killBtn.onclick = async () => {
      if (await confirmDialog({ title: 'Pause all shared agents?', body: 'Every shared agent turns off right away, for every device. You can turn them on again one by one.', confirm: 'Pause all', danger: true })) {
        try {
          const r = await api('pap-kill-switch');
          toast('Paused ' + plural(r.disabled_count || 0, 'shared agent') + '.');
          await loadPapFull();
          refresh(true);
        } catch (e) { toast(e.message, { error: true }); }
      }
    };

    const heroBox = h('div', { class: 'page-head' });
    const tabs = [
      ['shares', 'My agents'], ['peers', 'Devices and questions'], ['offline', 'Invites'],
      ['approvals', 'Approvals'], ['audit', 'Activity']
    ];
    const tabBar = h('div', { class: 'segmented', role: 'tablist', 'aria-label': 'Personal Agents' });
    const bodyBox = h('div', {});
    const selectTab = (id) => {
      agentsTab = id;
      drawTabs();
      drawBody();
      tabBar.querySelector('[aria-selected="true"]')?.focus({ preventScroll: true });
    };

    const drawHero = () => {
      const p = papFullCache || S.pap || {};
      heroBox.replaceChildren(
        h('div', {}, h('h1', { text: 'Personal Agents' }),
          h('p', { class: 'muted', text: 'Give an agent notes, files or a model. Keep it private or share it with someone you trust.' })),
        h('div', { class: 'btn-row' }, refreshBtn, ((p.agents || []).some((a) => a.enabled) || S.personal_agents?.shared || S.personal_agents?.responders) ? killBtn : null));
    };

    const drawTabs = () => {
      const p = papFullCache || S.pap || {};
      const pendingCount = (p.approvals || []).filter((a) => a.status === 'pending').length || Number(p.pending_approvals_count || 0);
      tabBar.replaceChildren(...tabs.map(([id, label]) =>
        h('button', {
          type: 'button', role: 'tab', 'aria-selected': String(agentsTab === id),
          onclick: () => selectTab(id),
        }, id === 'approvals' && pendingCount > 0 ? `${label} (${pendingCount})` : label)));
    };

    const drawBody = () => {
      bodyBox.replaceChildren();
      const p = papFullCache;
      if (!p) {
        bodyBox.append(h('p', { class: 'muted', text: 'Loading…' }));
        return;
      }

      if (agentsTab === 'shares') {
        const entries = p.agents || [];
        const local = entries.find((a) => a.source === 'local');
        const remote = entries.filter((a) => a.source === 'server');
        const paired = (p.offline_peers || []).filter((a) => !String(a.peer_id).startsWith('server:'));
        const shared = entries.filter((a) => a.effectively_shared);
        const canHost = S.role !== 'client';
        const reload = async () => { lastOfflineInvite = null; await loadPapFull(); await refresh(); };
        const heading = (symbol, title) => h('h2', { class: 'source-title' }, icon(symbol), title);
        const selectPeer = button('Manage devices', { iconName: 'devices', onclick: () => selectTab('peers') });
        const invite = button('Invite a device', { iconName: 'link', onclick: () => selectTab('offline') });
        const access = (a) => {
          const name = agentName(a.agent_name);
          const toggle = h('input', { type: 'checkbox', checked: a.enabled, disabled: !a.enabled && (!canHost || !a.available || !p.enabled), 'aria-label': 'Share ' + name });
          const gated = a.tier === 'high_risk_gated';
          const mode = gated ? null : h('select', { class: 'input', 'aria-label': 'Access for ' + name },
            ...Object.entries(ACCESS_MODE_LABELS).map(([val, label]) => h('option', { value: val, selected: a.access_mode === val }, label)));
          const save = async () => {
            toggle.disabled = true;
            if (mode) mode.disabled = true;
            try {
              await api('pap-set-agent-share', { agent_name: a.agent_name, enabled: toggle.checked, access_mode: mode?.value || 'ask_every_call' });
              await reload();
            } catch (err) { toast(err.message, { error: true }); await loadPapFull(); }
          };
          if (mode) mode.onchange = save;
          toggle.onchange = save;
          const owners = paired.filter((pr) => (pr.allowed_agents || []).includes(a.agent_name));
          return h('div', { class: 'agent-access' },
            h('label', { class: 'toggle' }, toggle, h('strong', { text: a.enabled ? 'Sharing on' : 'Share' })),
            mode || h('span', { class: 'subtle', text: 'Ask me every time' }),
            a.enabled ? h('span', { class: 'subtle', text: !a.available ? 'Offline' : owners.length ? plural(owners.length, 'device') + ' allowed' : 'No devices allowed yet' }) : null);
        };
        const localBox = h('section', { class: 'pap-panel agent-source' },
          heading('bolt', 'Local AI'),
          h('p', { class: 'muted', text: local ? 'Ollama on this computer answers one question at a time. You approve each request.' :
            'Use a model in Ollama for individual questions. You can review each request before it runs.' }),
          local ? h('strong', { class: 'model-name', text: p.local_model }) : null,
          h('div', { class: 'btn-row' },
            local ? button('Try privately', { kind: 'primary', iconName: 'chat', onclick: tryLocalModel }) : null,
            button(local ? 'Edit model' : 'Set up Local AI', { kind: local ? '' : 'primary', iconName: local ? 'settings' : 'plus', onclick: () => editLocalModel(reload) })),
          local ? access(local) : h('p', { class: 'source-note' }, icon('lock', 'icon sm'), 'No model connected. Sharing is off.'));
        const serverBox = h('section', { class: 'pap-panel agent-source' },
          heading('server', 'Server agents'),
          h('p', { class: 'muted', text: remote.length ? 'Only agents the server makes available to this device can answer requests.' :
            'Connect to an AutoYou server and ask its owner to grant this device access. Available agents will appear here.' }),
          h('div', { class: 'btn-row' }, S.role !== 'host' ? button('Join a server', { iconName: 'join', onclick: () => openJoin() }) :
            button('Review role', { iconName: 'settings', onclick: () => go('/settings') })),
          h('p', { class: 'source-note' }, icon('agent', 'icon sm'), remote.some((a) => a.available) ?
            plural(remote.filter((a) => a.available).length, 'agent') + ' available' : 'No server agents available'));
        const support = h('section', { class: 'pap-panel agent-access-summary' },
          h('div', {}, heading('shield', 'Device access'),
            h('p', { class: 'muted', text: !canHost ? 'Open a personal agent and choose Share. To invite devices here, switch to Both or Host.' : shared.length ?
              'Allow agents for each paired device, or send an agent invite with the current selection.' :
              'For Local AI or server agents, turn on sharing and choose a device. Personal agents have their own Share button.' })),
          h('div', { class: 'btn-row' }, selectPeer, canHost && shared.length ? invite : null));
        bodyBox.append(personal.shelf(paired, reload),
          h('h2', { class: 'pa-secondary', text: 'Other ways to answer' }),
          h('div', { class: 'agent-sources' }, localBox, serverBox), support);
        if (remote.length) {
          const list = h('div', { class: 'pap-scroll-list' });
          const drawList = () => {
            const rows = remote.filter((a) => agentName(a.agent_name).toLowerCase().includes(agentsSearch.toLowerCase()));
            list.replaceChildren(...rows.map((a) => h('div', { class: 'pap-agent-row' },
              h('strong', { text: agentName(a.agent_name) }),
              h('span', { class: 'pap-tier-pill ' + a.tier, text: TIER_LABELS[a.tier] || 'Approval required' }), access(a))));
            if (!rows.length) list.append(h('p', { class: 'list-empty', text: 'No agents match your search.' }));
          };
          if (remote.length > 5) bodyBox.append(h('input', { class: 'input agent-search', type: 'search', value: agentsSearch,
            placeholder: 'Search server agents', 'aria-label': 'Search server agents', oninput: (e) => { agentsSearch = e.target.value; drawList(); } }));
          else agentsSearch = '';
          drawList();
          bodyBox.append(list);
        }
        if (entries.length) bodyBox.append(h('details', { class: 'advanced' }, h('summary', { text: 'Request limits per device' }),
          h('ul', {}, entries.map((a) => h('li', { text: agentName(a.agent_name) + ' - ' + plural(a.rate_limit_rpm, 'request') + ' per minute' })))));
      } else if (agentsTab === 'offline') {
        bodyBox.append(buildOfflinePapPairingPanel());
      } else if (agentsTab === 'approvals') {
        const list = p.approvals || [];
        if (!list.length) {
          bodyBox.append(h('div', { class: 'empty' },
            icon('shield', 'icon'),
            h('h2', { text: 'Nothing to approve' }),
            h('p', { class: 'muted', text: 'When a device or an AutoYou server needs your permission, the full request appears here. It does not run until you allow it.' })));
        } else {
          const stack = h('div', { style: 'display:grid;gap:12px' });
          for (const ap of list) {
            const termsObj = (ap.terms && typeof ap.terms === 'object') ? ap.terms : {};
            // The whole request is shown on its own, never cut off.
            const requestBox = termsObj.request
              ? h('pre', { style: 'margin:0;padding:10px;border-radius:10px;background:var(--surface-2);max-height:240px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;font:inherit', tabindex: '0', 'aria-label': 'Full request', text: String(termsObj.request) })
              : null;
            const termsGrid = h('div', { class: 'pap-terms-grid' },
              ...Object.entries(termsObj).filter(([k, v]) => v != null && v !== '' && !(requestBox && ['request', 'prompt_preview'].includes(k))).slice(0, 12).map(([k, v]) =>
                h('div', { class: 'pap-terms-kv' },
                  h('strong', { text: TERM_LABELS[k] || sentence(k) }),
                  h('span', { text: termText(k, v) }))));
            const isPending = ap.status === 'pending';
            const card = h('div', { class: 'pap-approval-card', style: isPending ? '' : 'border-color:var(--line);opacity:0.75' },
              h('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap' },
                  h('strong', { text: ap.company_name || ap.domain }),
                  ap.safety_tier ? h('span', { class: 'pap-tier-pill ' + ap.safety_tier, text: TIER_LABELS[ap.safety_tier] || sentence(ap.safety_tier) }) : null,
                  h('span', { class: 'chip', text: sentence(APPROVAL_STATUS_LABELS[ap.status] || ap.status) })),
              h('div', { text: ap.summary || 'This action needs your approval.' }),
              requestBox,
              termsGrid.childElementCount ? termsGrid : null,
              isPending ? h('div', { class: 'btn-row' },
                button(ap.source === 'peer' ? 'Allow once' : 'Approve', { kind: 'primary', size: 'sm', iconName: 'check', onclick: async () => {
                  try { await api('pap-decide-approval', { approval_id: ap.approval_id, decision: 'approved' }); toast('Approved.'); await loadPapFull(); refresh(); }
                  catch (e) { toast(e.message, { error: true }); }
                } }),
                button('Decline', { kind: 'danger', size: 'sm', iconName: 'x', onclick: async () => {
                  try { await api('pap-decide-approval', { approval_id: ap.approval_id, decision: 'declined' }); toast('Declined.'); await loadPapFull(); refresh(); }
                  catch (e) { toast(e.message, { error: true }); }
                } })) : null);
            stack.append(card);
          }
          bodyBox.append(stack);
        }
      } else if (agentsTab === 'peers') {
        const peers = p.offline_peers || [];
        const list = h('ul', { class: 'list' });
        if (!peers.length) {
          list.append(h('li', { class: 'list-empty', text: 'No paired devices yet. Open Invites to create or use an agent invite.' }));
        }
        const shared = (p.agents || []).filter((a) => a.effectively_shared);
        for (const peer of peers) {
          // A connected server is not a device that asks for agents here.
          const agentPicks = String(peer.peer_id).startsWith('server:') ? null : h('div', { class: 'chip-row', role: 'group', 'aria-label': 'Agents ' + (peer.peer_name || 'this device') + ' may use', style: 'align-items:center;margin-top:8px' },
            shared.length ? h('span', { class: 'subtle', text: 'Allow access to' }) : null,
            ...shared.map((a) => {
              const allowed = (peer.allowed_agents || []).includes(a.agent_name);
              const pick = h('input', { type: 'checkbox', checked: allowed });
              pick.onchange = async () => {
                const next = allowed ? peer.allowed_agents.filter((n) => n !== a.agent_name) : [...(peer.allowed_agents || []), a.agent_name];
                try { await api('pap-set-peer-agents', { peer_id: peer.peer_id, allowed_agents: next }); await loadPapFull(); refresh(); }
                catch (e) { pick.checked = allowed; toast(e.message, { error: true }); }
              };
              return h('label', { class: 'check-chip' }, pick, agentName(a.agent_name));
            }),
            shared.length ? null : h('span', { class: 'subtle', text: 'To grant access here, turn on an agent in My agents first.' }));
          const adv = (findConnection(peer.peer_id)?.status === 'online' ? peer.advertised_agents || [] : []).map((a) => a.agent_name || a.name).filter(Boolean);
          list.append(h('li', { class: 'row' },
            avatar(peer.peer_name || peer.peer_id, peer.peer_id),
            h('div', { class: 'body' },
              h('div', { class: 'title' }, peer.peer_name || peer.peer_id,
                String(peer.peer_id).startsWith('server:') ? h('span', { class: 'chip signal', text: 'AutoYou server' }) : null),
              h('div', { class: 'meta', text: 'Can use here: ' + (agentNames(peer.allowed_agents) || 'no agents') }),
              h('div', { class: 'meta', text: 'Shares with you: ' + (agentNames(adv) || 'no agents') }),
              agentPicks),
            button('Remove', { kind: 'danger', size: 'sm', onclick: async () => {
              try { await api('pap-revoke-peer', { peer_id: peer.peer_id }); toast('Removed ' + (peer.peer_name || peer.peer_id)); await loadPapFull(); refresh(); }
              catch (e) { toast(e.message, { error: true }); }
            } })));
        }
        for (const removed of p.removed_peers || []) {
          list.append(h('li', { class: 'row' }, h('span', { class: 'body', text: removed.name || removed.id }),
            button('Allow pairing again', {size: 'sm', onclick: async () => {
              if (!await confirmDialog({title: 'Allow agent pairing again?', body: 'This device can pair again. You choose which agents to share.', confirm:'Allow'})) return;
              try {await api('pap-reapprove-peer',{peer_id:removed.id}); await loadPapFull(); refresh();} catch(error){toast(error.message,{error:true});}
            }})));
        }
        bodyBox.append(list);
        // Only online devices that share agents can answer a question.
        const providers = peers.filter((pr) => pr.advertised_agents?.length && findConnection(pr.peer_id)?.status === 'online');
        if (!providers.length) return;
        const peerSel = h('select', { class: 'input', 'aria-label': 'Device' },
          ...providers.map((pr) => h('option', { value: pr.peer_id, selected: papTestPeerId === pr.peer_id }, pr.peer_name || pr.peer_id)));
        const agentIn = h('select', { class: 'input', 'aria-label': 'Agent', onchange: (e) => { papTestAgent = e.target.value; } });
        const showAgents = () => {
          const provider = providers.find((pr) => pr.peer_id === peerSel.value);
          const names = (provider?.advertised_agents || []).map((a) => a.agent_name || a.name).filter(Boolean);
          agentIn.replaceChildren(...names.map((id) => h('option', { value: id, selected: papTestAgent === id }, agentName(id))));
        };
        peerSel.onchange = () => { papTestPeerId = peerSel.value; showAgents(); };
        showAgents();
        const promptIn = h('input', {
          class: 'input', value: papTestPrompt,
          'aria-label': 'Your question', placeholder: 'What do you want to ask?',
          oninput: (e) => { papTestPrompt = e.target.value; },
        });
        const outPre = h('pre', { id: 'pap-result', class: papResultText ? '' : 'hidden', role: 'status', text: papResultText, style: 'margin:0;padding:10px;border-radius:10px;background:var(--surface-2);overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;font:inherit' });
        const sendBtn = button('Ask', { kind: 'primary', size: 'sm', iconName: 'send' });
        const answerText = (res) => {
          const body = (res && res.body) || res || {};
          const status = Number((res && (res.status_code || res.status)) || 0);
          if (body.text) return body.text;
          if (body.ok || (status >= 200 && status < 300)) {
            return body.data ? 'Done. The agent sent this:\n' + JSON.stringify(body.data, null, 2) : 'Done. The agent sent no text back.';
          }
          return REQUEST_ERROR_TEXT[body.error] || body.message || REQUEST_ERROR_TEXT.agent_failed;
        };
        const showResult = (value) => {
          papResultText = typeof value === 'string' ? value : answerText(value);
          const out = document.getElementById('pap-result');
          if (out) { out.classList.remove('hidden'); out.textContent = papResultText; }
        };
        const invoke = async (request) => {
          const res = await streamed('pap-peer-invoke', request, showResult);
          const operation = res.body?.error === 'approval_required' ? res.body.operation : null;
          if (!operation) { showResult(res); return; }
          showResult('Waiting for the owner of that device to approve this request. It runs as soon as they do.');
          // The answer arrives as an event; approving allows exactly this request, once.
          waitingPapRequest = {
            id: operation.operation_id,
            answer: async (status) => {
              if (status !== 'approved') { showResult('The owner of that device declined this request.'); return; }
              showResult('Approved. Running…');
              try { await invoke({ ...request, approval_id: operation.operation_id }); } catch (e) { showResult(e.message); }
            },
          };
        };
        sendBtn.onclick = () => busy(sendBtn, async () => {
          if (!peerSel.value || !agentIn.value.trim() || !promptIn.value.trim()) {
            toast('Choose a device, then enter an agent and your question.', { error: true }); return;
          }
          try {
            await invoke({ peer_id: peerSel.value, agent_name: agentIn.value, prompt: promptIn.value.trim() });
          } catch (e) { toast(e.message, { error: true }); }
        });
        bodyBox.append(h('div', { class: 'pap-panel', style: 'margin-top:16px' },
          h('h2', { style: 'margin:0', text: 'Ask a shared agent' }),
          h('p', { class: 'muted', style: 'margin:0', text: 'Ask an agent that another device shares with you.' }),
          h('div', { class: 'input-row' }, peerSel, agentIn),
          h('div', { class: 'input-row' }, promptIn, sendBtn),
          outPre));
      } else if (agentsTab === 'audit') {
        const events = p.audit || [];
        const list = h('ul', { class: 'list' });
        if (!events.length) {
          list.append(h('li', { class: 'list-empty', text: 'Nothing yet. Requests to your agents and changes to sharing appear here.' }));
        }
        for (const ev of events) {
          const line = activityText(ev, p.offline_peers || []);
          list.append(h('li', { class: 'row' },
            h('div', { class: 'body' },
              h('div', { class: 'title', style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap' },
                h('span', { class: 'pap-audit-badge ' + ev.decision, text: line.badge }),
                h('strong', { text: line.title }),
                h('span', { class: 'subtle', style: 'font-size:12px', text: ago(ev.at_ms) })),
              h('div', { class: 'meta', style: 'white-space:normal', text: line.detail }))));
        }
        bodyBox.append(list);
      }
    };

    const loadPapFull = async (refreshBindings = false) => {
      try {
        const next = await api('pap-status', refreshBindings ? { refresh: true } : {});
        if (!page.isConnected) return;
        papFullCache = next;
        drawHero();
        drawTabs();
        drawBody();
      } catch (e) { toast(e.message, { error: true }); }
    };
    refreshBtn.onclick = () => busy(refreshBtn, () => loadPapFull(true));
    drawHero();
    drawTabs();
    page.append(heroBox, h('div', { class: 'subnav' }, tabBar), bodyBox);
    main.append(page);
    loadPapFull();
  }

  const themes = [
    ['auto', 'System', 'Follow this device'],
    ['light', 'Light', 'White and violet'],
    ['dark', 'Dark', 'Blue and purple'],
    ['crimson', 'Crimson', 'Black and red'],
    ['neon', 'Neon', 'Green and cyan'],
    ['retro', 'Retro', 'Parchment and rust'],
    ['orbit', 'Orbit', 'Futuristic ice blue']
  ];

  function themeName(value) {
    return themes.some(([key]) => value === key) ? value : 'auto';
  }

  function appearance() {
    const selected = themeName(safeLocal('get', 'ayc-theme'));
    const choices = h('div', { class: 'theme-grid', role: 'group', 'aria-label': 'Appearance' });
    for (const [key, title, description] of themes) {
      const choose = h('button', {
        type: 'button', class: 'theme-choice', 'data-palette': key, 'aria-pressed': String(key === selected),
        onclick: () => {
          setTheme(key);
          for (const item of choices.children) item.setAttribute('aria-pressed', String(item === choose));
        }
      }, h('span', { class: 'theme-sample', 'aria-hidden': 'true' }),
      h('strong', { text: title }), h('small', { text: description }));
      choices.append(choose);
    }
    return h('section', { class: 'section appearance' }, h('h2', { text: 'Appearance' }),
      h('p', { class: 'muted', text: 'System follows light or dark mode on this device. If no preference is available, it uses light.' }),
      choices);
  }

  function setTheme(value) {
    const key = themeName(value);
    if (key === 'auto') delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = key;
    safeLocal('set', 'ayc-theme', key);
  }

  // ---------- Invite and join (devices and AutoYou servers) ----------
  async function openInvite() {
    if (S?.role === 'client') return toast('To invite someone, switch to Both or Host.');
    dialog(async (box, api2) => {
      append(box, [dialogHead('Invite someone', 'Send this link, or let them scan the QR code. Everything between the two devices is encrypted.', api2)]);
      const content = h('div', { 'aria-live': 'polite' }, h('p', { class: 'subtle', text: 'Creating a link…' }));
      box.append(content);
      let timer = null;
      api2.onclose = () => clearInterval(timer);
      const draw = async (reset = false) => {
        try {
          const invite = await api('invite', { reset });
          const qr = h('div', { class: 'qr', 'aria-label': 'QR code for the invite link' });
          qr.innerHTML = invite.qr;
          const field = h('input', { class: 'input', readonly: true, value: invite.link, 'aria-label': 'Invite link', onfocus: (e) => e.target.select() });
          const expiry = h('p', { class: 'subtle', style: 'text-align:center' });
          const tick = () => {
            if (!invite.expires_at_ms) { expiry.textContent = 'Works until you reset it.'; return; }
            const left = Math.max(0, invite.expires_at_ms - Date.now());
            const minutes = Math.floor(left / 60000); const seconds = Math.floor((left % 60000) / 1000);
            expiry.textContent = left ? (invite.single_use ? 'Works once. ' : '') + 'Expires in ' + minutes + ':' + String(seconds).padStart(2, '0') : 'Expired. Create a new link.';
          };
          clearInterval(timer); tick(); timer = setInterval(tick, 1000);
          const needs = invite.needs_code ? 'They also need your password and a code from your authenticator app.' : invite.needs_password ? 'They also need your password.' : null;
          content.replaceChildren();
          append(content, [qr, expiry,
            h('div', { class: 'input-row', style: 'margin-top:12px' }, field, button('Copy', { kind: 'primary', iconName: 'copy', onclick: () => copy(invite.link) })),
            needs ? h('p', { class: 'muted', style: 'margin-top:12px', text: needs }) : null,
            h('div', { class: 'dialog-foot' },
              invite.single_use ? button('Cancel invites', { kind: 'danger', onclick: async () => {
                await api('cancel-invites');
                toast('Open invites cancelled.');
                api2.close();
              } }) : null,
              invite.single_use ? button('New link', { iconName: 'refresh', onclick: () => draw() }) : button('Reset link', { kind: 'danger', iconName: 'refresh', onclick: async () => {
                if (await confirmDialog({ title: 'Reset the share link?', body: 'Links you already sent stop working. Devices that already joined stay connected.', confirm: 'Reset link', danger: true })) draw(true);
              } }),
              button('Done', { onclick: () => api2.close() }))]);
        } catch (error) {
          content.replaceChildren(h('p', { class: 'error', text: error.message }));
        }
      };
      draw();
    }, { label: 'Invite someone' });
  }

  let queuedJoin = null;
  function openJoin(prefill = '') {
    if (document.querySelector('.onboard')) { queuedJoin = prefill; return; }
    if (!prefill && S?.role === 'host') return toast('To join another device, switch to Both or Join.');
    dialog((box, api2) => {
      append(box, [dialogHead('Join a device or server', prefill ? 'Check where you are connecting, then select Connect.' : 'Paste an invite link, an AutoYou server invite (it starts with /otp), or the address of your AutoYou server.', api2)]);
      const link = h('textarea', { class: 'input', id: 'join-link', placeholder: 'Paste the invite here', spellcheck: 'false' });
      link.value = prefill;
      const preview = h('div', { 'aria-live': 'polite' });
      const password = h('input', { class: 'input', type: 'password', id: 'join-pw', autocomplete: 'off' });
      const code = h('input', { class: 'input', id: 'join-code', autocomplete: 'one-time-code', maxlength: '64' });
      const pwField = h('div', { class: 'field hidden' }, h('label', { for: 'join-pw', id: 'join-pw-label', text: 'Password' }), password);
      const codeField = h('div', { class: 'field hidden' }, h('label', { for: 'join-code', id: 'join-code-label', text: 'Pairing code or 6-digit code' }), code);
      const pin = h('input', { class: 'input', type: 'password', id: 'join-pin', autocomplete: 'off', maxlength: '32' });
      const pinField = h('div', { class: 'field hidden' }, h('label', { for: 'join-pin', text: 'PIN from the other person' }), pin);
      const peerReplyBox = h('div', { class: 'hidden', id: 'join-peer-reply' });
      const error = h('p', { class: 'error', role: 'alert' });
      const join = button('Connect', { kind: 'primary' });
      const cancel = button('Cancel', { onclick: () => api2.close() });
      let currentKind = null;
      let timer = null;
      const inspect = async () => {
        error.textContent = '';
        peerReplyBox.classList.add('hidden');
        peerReplyBox.replaceChildren();
        join.classList.remove('hidden');
        cancel.textContent = 'Cancel';
        const value = link.value.trim();
        if (!value) { currentKind = null; preview.replaceChildren(); return; }
        try {
          const info = await api('preview', { link: value });
          currentKind = info.kind || null;
          const isPap = info.kind === 'pap-offline';
          const isPeerOffer = info.kind === 'peer-link-offer';
          const isPeerAnswer = info.kind === 'peer-link-answer';
          const isSrv = info.kind === 'autoyou-server-sctp' || info.kind === 'autoyou-server';
          const modeText = isPap ? 'Invite to use its agents'
            : isPeerOffer ? 'Connects two AutoYou apps'
              : isPeerAnswer ? 'Finishes the connection you started'
                : isSrv ? 'AutoYou server'
                  : (MODE_TEXT[info.mode] || {}).title || '';
          const papNote = isPap && (info.allowed_agents || []).length
            ? 'Agents: ' + agentNames(info.allowed_agents)
            : (info.pap && (info.pap.shared_agents || []).length ? 'Agents: ' + agentNames(info.pap.shared_agents) : null);
          preview.replaceChildren(h('div', { class: 'preview' },
            avatar(info.organization_name || info.name || 'Device', info.host || info.host_fingerprint || info.invitation_id || 'server', { server: isSrv }),
            h('div', { class: 'body' },
              h('div', { class: 'title', style: 'font-weight:650', text: info.organization_name || info.name || 'Device ' + (info.short_id || '') }),
              h('div', { class: 'meta subtle', text: [modeText, (info.host_fingerprint || info.host) ? "Host · " + (info.host_fingerprint || info.host).slice(0, 22) : null, papNote, !isSrv && info.apps && info.apps.length ? 'Shares ' + info.apps.map((app) => (isInternet(app) ? 'internet access' : app)).join(', ') : null].filter(Boolean).join(' · ') }),
              info.expired ? h('div', { class: 'error', text: 'This link has expired. Ask for a new one.' }) : null)));
          pwField.classList.toggle('hidden', !info.needs_password);
          codeField.classList.toggle('hidden', !info.needs_code);
          pinField.classList.toggle('hidden', !info.require_pin);
          const pwLbl = box.querySelector('#join-pw-label');
          if (pwLbl) pwLbl.textContent = isPeerOffer ? 'Peer Link key of the other device' : 'Password';
          password.type = isPeerOffer ? 'text' : 'password';
          password.placeholder = isPeerOffer ? 'Paste its key here' : '';
          join.textContent = isPeerOffer ? 'Accept and make reply' : 'Connect';
          const lbl = box.querySelector('#join-code-label');
          if (lbl) lbl.textContent = info.kind === 'autoyou-server-sctp' ? 'Pairing code or 6-digit code' : '6-digit code from the authenticator app';
        } catch (e) {
          currentKind = null;
          preview.replaceChildren(h('p', { class: 'error', text: e.message }));
        }
      };
      link.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(inspect, 220); });
      join.onclick = () => busy(join, async () => {
        error.textContent = '';
        if (!link.value.trim()) { error.textContent = 'Paste an invite or a server address first.'; link.focus(); return; }
        try {
          const val = link.value.trim();
          if (val.startsWith('ay://a#') || val.startsWith('aypap1.') || val.toLowerCase().startsWith('autoyou-connect://pap#t=') || val.toLowerCase().startsWith('autoyou://pap#t=')) {
            const redeemed = await api('pap-redeem-ticket', { ticket: val, pin: pin.value, password: password.value, code: code.value });
            api2.close();
            await refresh(true);
            toast('Connected to ' + redeemed.peer_name + '.');
            go('/c/' + encodeURIComponent(redeemed.conversation));
            return;
          }
          if (currentKind === 'peer-link-offer' || val.startsWith('/peerpair\n') || val.startsWith('/peerpair ') || val.includes('/peer-link/#message=') || val.includes('/peer/connect#message=')) {
            const r = await api('peer-link-accept', { link: val, authenticator: password.value });
            const shareText = r.share_url || r.reply || '';
            const outArea = h('textarea', { class: 'input', id: 'join-peer-reply-text', rows: '3', readonly: true });
            outArea.value = shareText;
            const qrWrap = h('div', { style: 'margin-top:8px' });
            qrWrap.innerHTML = r.qr || '';
            peerReplyBox.replaceChildren(
              h('p', { class: 'muted', style: 'margin:8px 0 6px', text: 'Reply ready for ' + (r.peer_name || 'the other device') + '. Send it back to that device to finish connecting. ' + REPLY_AS_TEXT }),
              outArea,
              h('div', { class: 'btn-row', style: 'margin-top:8px' },
                button('Copy reply link', { kind: 'primary', size: 'sm', iconName: 'copy', onclick: () => copy(shareText, 'Peer Link reply link') }),
                button('Copy reply as text', { size: 'sm', onclick: () => copy(r.reply || '', 'Peer Link reply') })),
              qrWrap);
            peerReplyBox.classList.remove('hidden');
            // The reply is made once for each invitation.
            join.classList.add('hidden');
            cancel.textContent = 'Close';
            return;
          }
          if (currentKind === 'peer-link-answer' || val.startsWith('/peerpair_answer')) {
            const r = await api('peer-link-complete', { answer: val });
            api2.close();
            await refresh(true);
            toast('Connected with Peer Link.');
            go('/c/' + encodeURIComponent(r.conversation));
            return;
          }
          const result = await api('join', { link: val, password: password.value, code: code.value });
          api2.close();
          await refresh(true);
          const c = findConnection(result.conversation);
          toast(result.already ? 'Already connected.' : 'Connected to ' + (c ? c.name : 'the other device'));
          go('/c/' + encodeURIComponent(result.conversation));
        } catch (e) {
          if (e.code === 'password_required') { pwField.classList.remove('hidden'); password.focus(); }
          if (e.code === 'code_required') { codeField.classList.remove('hidden'); code.focus(); }
          error.textContent = e.message;
        }
      });
      for (const input of [password, code, pin]) input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !join.classList.contains('hidden')) join.click(); });
      append(box, [h('div', { class: 'field' }, h('label', { for: 'join-link', text: 'Invite or server address' }), link), preview, pinField, pwField, codeField, peerReplyBox, error,
        h('div', { class: 'dialog-foot' }, cancel, join)]);
      if (prefill) inspect();
    }, { wide: true, label: 'Join a device or server' });
  }
  window.__aycOpenLink = (link) => openJoin(link);

  // ---------- Voice & Video Calls (with Live Voice Aura, Timer & Screen Share) ----------
  const calls = new Map();
  const MAX_CALL_CANDIDATES = 64;
  const MAX_BROWSER_CALLS = 64;
  const finishedCalls = new Map();
  function ownsCall(state, pc) {
    return calls.get(state.session) === state && !state.ended && (pc === undefined || state.pc === pc);
  }
  function stopCallStream(stream) { stream?.getTracks().forEach((track) => track.stop()); }
  function callKey(session, id) { return JSON.stringify([session, id]); }
  function rememberFinishedCall(session, id) {
    finishedCalls.set(callKey(session, id), Date.now() + 300000);
    while (finishedCalls.size > 256) finishedCalls.delete(finishedCalls.keys().next().value);
  }
  function pruneCallInbox() {
    const now = Date.now();
    for (const [key, expiry] of finishedCalls) if (expiry <= now) finishedCalls.delete(key);
    for (const [session, state] of calls) {
      if (state.pendingOnly && state.expiresAt <= now) {
        state.pendingCandidates.length = 0;
        calls.delete(session);
      }
    }
  }
  function callCandidate(value) {
    if (!value || typeof value !== 'object' || typeof value.candidate !== 'string' || value.candidate.length > 4096) return null;
    if (value.sdpMid != null && (typeof value.sdpMid !== 'string' || value.sdpMid.length > 256)) return null;
    if (value.sdpMLineIndex != null && (!Number.isInteger(value.sdpMLineIndex) || value.sdpMLineIndex < 0 || value.sdpMLineIndex > 65535)) return null;
    if (value.usernameFragment != null && (typeof value.usernameFragment !== 'string' || value.usernameFragment.length > 256)) return null;
    return { candidate: value.candidate, sdpMid: value.sdpMid ?? null, sdpMLineIndex: value.sdpMLineIndex ?? null,
      ...(value.usernameFragment == null ? {} : { usernameFragment: value.usernameFragment }) };
  }
  function iceServers() {
    if (S?.settings?.local_calls || S?.settings?.managed_calls || S?.settings?.custom_calls) return [];
    const urls = (S && S.settings.ice_servers) || [];
    if (urls.length) return [{ urls }];
    return [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302'] }];
  }
  function gathered(pc) {
    if (pc.iceGatheringState === 'complete') return Promise.resolve();
    return new Promise((resolve) => {
      const timer = setTimeout(resolve, 4000);
      pc.addEventListener('icegatheringstatechange', () => { if (pc.iceGatheringState === 'complete') { clearTimeout(timer); resolve(); } });
    });
  }
  function sendCall(session, event) { return api('call', { session, event }); }

  function newCallId() {
    if (typeof globalThis.crypto?.randomUUID === 'function') return globalThis.crypto.randomUUID().toLowerCase();
    if (typeof globalThis.crypto?.getRandomValues !== 'function') throw new Error('Secure randomness is unavailable for this call.');
    // LAN HTTP pages do not expose randomUUID, but still expose getRandomValues.
    const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join('');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  function attachRemotePlayback(el, state) {
    if (!state.remoteStream) return;
    const stream = state.remoteStream;
    if (el.srcObject !== stream) el.srcObject = stream;
    const p = el.play && el.play();
    if (p && typeof p.catch === 'function') {
      p.then(() => {
        if (!ownsCall(state) || el.srcObject !== stream) return;
        if (state.audioBlocked) { state.audioBlocked = false; callPanel(state); }
      }).catch(() => {
        if (!ownsCall(state) || el.srcObject !== stream) return;
        if (!state.audioBlocked) { state.audioBlocked = true; callPanel(state); }
      });
    }
  }

  function callPanel(state) {
    if (!ownsCall(state)) return;
    let panel = document.getElementById('call');
    if (!panel) {
      panel = h('div', { class: 'call', id: 'call', role: 'dialog', 'aria-label': 'Call' });
      document.body.append(panel);
    }
    panel.dataset.callSession = String(state.session);
    panel.dataset.callId = state.id;
    const wantTag = state.video ? 'VIDEO' : 'AUDIO';
    if (!state.remoteEl || state.remoteEl.tagName !== wantTag) {
      state.remoteEl = state.video
        ? h('video', { class: 'remote', autoplay: true, playsinline: true })
        : h('audio', { class: 'remote-audio', autoplay: true, playsinline: true });
    }
    if (!state.localEl) {
      state.localEl = h('video', { class: 'local', autoplay: true, playsinline: true, muted: true });
      state.localEl.muted = true;
    }
    const remote = state.remoteEl;
    const local = state.localEl;
    if (state.displayStream || state.stream) {
      const targetLocal = state.displayStream || state.stream;
      if (local.srcObject !== targetLocal) local.srcObject = targetLocal;
    }

    const hasLocalAudio = Boolean(state.stream && state.stream.getAudioTracks().length);
    const audioOn = hasLocalAudio ? state.stream.getAudioTracks().some((t) => t.enabled) : false;
    const videoOn = state.stream ? state.stream.getVideoTracks().some((t) => t.enabled) : false;
    const mute = button('', {
      iconName: audioOn ? 'mic' : 'mic-off',
      title: hasLocalAudio ? (audioOn ? 'Mute' : 'Unmute') : 'Microphone not available',
      disabled: !hasLocalAudio,
      onclick: () => toggleTrack(state, 'audio'),
    });
    mute.setAttribute('aria-pressed', String(!audioOn));
    const camera = state.video ? button('', { iconName: videoOn ? 'video' : 'camera-off', title: videoOn ? 'Turn camera off' : 'Turn camera on', onclick: () => toggleTrack(state, 'video') }) : null;
    if (camera) camera.setAttribute('aria-pressed', String(!videoOn));
    const screenBtn = state.video && navigator.mediaDevices?.getDisplayMedia
      ? button('', { iconName: 'screen', title: state.displayStream ? 'Stop sharing screen' : 'Share screen', onclick: () => toggleScreenShare(state) })
      : null;
    if (screenBtn) screenBtn.setAttribute('aria-pressed', String(Boolean(state.displayStream)));
    const enableSound = state.audioBlocked
      ? button('Turn on sound', { kind: 'primary', size: 'sm', onclick: () => { state.audioBlocked = false; attachRemotePlayback(remote, state); callPanel(state); } })
      : null;

    const timerText = state.connectedAt ? formatDuration((Date.now() - state.connectedAt) / 1000) : state.status;
    const voiceDetail = state.receiveOnly ? `${state.status} · Listening only` : state.status;
    panel.replaceChildren(
      h('div', { class: 'call-head' },
        h('div', {}, h('h2', { style: 'color:inherit', text: state.name }), h('div', { class: 'status', id: 'call-timer', text: timerText })),
        h('span', { class: 'chip', text: state.displayStream ? 'Screen sharing' : state.video ? 'Video call' : 'Voice call' })),
      h('div', { class: 'call-stage' }, state.video ? [remote, local] : h('div', { class: 'voice' },
        h('div', { class: 'voice-halo', id: 'call-halo' }, avatar(state.name, state.key, { size: 'lg' })),
        h('p', { text: voiceDetail }), enableSound, remote)),
      h('div', { class: 'call-controls' }, mute, camera, screenBtn, button('', { kind: 'danger solid', iconName: 'hangup', title: 'Hang up', onclick: () => hangup(state.session, true, state) })));
    if (state.remoteStream) attachRemotePlayback(remote, state);
  }
  function closeCallPanel(state) {
    const panel = document.getElementById('call');
    if (!panel || (state && (panel.dataset.callSession !== String(state.session) || panel.dataset.callId !== state.id))) return;
    panel.remove();
  }

  async function toggleScreenShare(state) {
    const pc = state.pc;
    if (!pc || !ownsCall(state, pc) || state.screenSharePending) return;
    if (state.displayStream) {
      stopCallStream(state.displayStream);
      state.displayStream = null;
      const camTrack = state.stream?.getVideoTracks()[0];
      const sender = pc.getSenders().find((s2) => s2.track && s2.track.kind === 'video');
      try { if (sender) await sender.replaceTrack(camTrack || null); } catch { /* retired sender */ }
      if (ownsCall(state, pc)) callPanel(state);
      return;
    }
    state.screenSharePending = true;
    let display = null;
    try {
      display = await navigator.mediaDevices.getDisplayMedia({ video: true });
      if (!ownsCall(state, pc)) return;
      const screenTrack = display.getVideoTracks()[0];
      const sender = pc.getSenders().find((s2) => s2.track && s2.track.kind === 'video');
      if (sender && screenTrack) {
        await sender.replaceTrack(screenTrack);
        if (!ownsCall(state, pc) || screenTrack.readyState === 'ended') return;
        state.displayStream = display;
        screenTrack.onended = () => {
          if (ownsCall(state, pc) && state.displayStream === display) toggleScreenShare(state);
        };
        callPanel(state);
      }
    } catch { /* cancelled */ }
    finally {
      state.screenSharePending = false;
      if (display && state.displayStream !== display) stopCallStream(display);
    }
  }

  function startCallMeter(state) {
    if (!state.stream) return;
    try {
      const ctx = new (window.AudioContext || window.webkitAudioContext)();
      state.audioCtx = ctx;
      const src = ctx.createMediaStreamSource(state.stream);
      const analyser = ctx.createAnalyser();
      analyser.fftSize = 64;
      src.connect(analyser);
      const bins = new Uint8Array(analyser.frequencyBinCount);
      state.meterTimer = setInterval(() => {
        if (!ownsCall(state)) return;
        if (state.connectedAt) {
          const el = document.getElementById('call-timer');
          if (el) el.textContent = 'Connected · ' + formatDuration((Date.now() - state.connectedAt) / 1000);
        }
        const halo = document.getElementById('call-halo');
        if (halo) {
          analyser.getByteFrequencyData(bins);
          const avg = bins.reduce((a, b) => a + b, 0) / bins.length;
          const spread = Math.min(28, Math.round((avg / 255) * 36));
          halo.style.boxShadow = `0 0 0 ${spread}px rgba(58, 160, 255, 0.25)`;
        }
      }, 120);
    } catch { /* ignore */ }
  }

  async function acquireCallMedia(wantVideo, active = () => true) {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      return { stream: null, video: false, receiveOnly: true, why: 'This browser can\'t use the microphone.' };
    }
    const attempts = wantVideo
      ? [
        { audio: { echoCancellation: true }, video: { width: { ideal: 1280 }, height: { ideal: 720 } } },
        { audio: true, video: true },
        { audio: true, video: false },
        { audio: false, video: true },
      ]
      : [
        { audio: { echoCancellation: true }, video: false },
        { audio: true, video: false },
      ];
    let lastError = null;
    let micError = null; // from the tries that ask for the microphone alone
    for (const constraints of attempts) {
      if (!active()) throw new Error('Call ended.');
      try {
        const stream = await navigator.mediaDevices.getUserMedia(constraints);
        if (!active()) { stopCallStream(stream); throw new Error('Call ended.'); }
        return {
          stream,
          video: Boolean(wantVideo && stream.getVideoTracks().length),
          receiveOnly: stream.getAudioTracks().length === 0 && stream.getVideoTracks().length === 0,
        };
      } catch (err) {
        if (!active()) throw err;
        lastError = err;
        if (!constraints.video) micError = err;
        if (err && (err.name === 'NotAllowedError' || err.name === 'SecurityError')) {
          throw err;
        }
      }
    }
    const msg = String((lastError && lastError.message) || '');
    const missingDevice = lastError && (
      ['NotFoundError', 'OverconstrainedError', 'NotReadableError', 'AbortError', 'TypeError'].includes(lastError.name)
      || /invalid constraint/i.test(msg)
    );
    if (missingDevice) {
      const why = micError.name === 'NotReadableError' ? 'Another app is using the microphone.'
        : micError.name === 'AbortError' ? 'The microphone could not start.' : 'No microphone was found on this device.';
      return { stream: null, video: false, receiveOnly: true, why };
    }
    throw lastError || new Error('The call could not start.');
  }

  async function flushPendingCandidates(state) {
    const pc = state.pc;
    if (!pc || !ownsCall(state, pc) || !state.remoteDescSet || state.flushingCandidates) return;
    state.flushingCandidates = true;
    try {
      while (state.pendingCandidates?.length) {
        if (!ownsCall(state, pc)) return;
        const candidate = state.pendingCandidates.shift();
        try { await pc.addIceCandidate(candidate); } catch { /* ignore late/invalid candidate */ }
      }
    } finally {
      state.flushingCandidates = false;
    }
  }

  async function makePeer(state, { incoming = false } = {}) {
    if (typeof RTCPeerConnection === 'undefined') {
      throw new ApiError('no_calls', 'This browser can\'t make calls. Open this page in another browser, then try again.');
    }
    state.pendingCandidates = state.pendingCandidates || [];
    state.remoteDescSet = false;
    const configured = !S?.settings?.local_calls && (S?.settings?.managed_calls || S?.settings?.custom_calls)
      ? await api('call-servers') : null;
    if (calls.get(state.session) !== state) throw new ApiError('ended', 'This call has ended.');
    const pc = new RTCPeerConnection({ iceServers: configured ?? iceServers() });
    state.pc = pc;
    pc.onicecandidate = (event) => {
      if (!ownsCall(state, pc) || !event.candidate || !state.id) return;
      const cand = typeof event.candidate.toJSON === 'function'
        ? event.candidate.toJSON()
        : {
          candidate: event.candidate.candidate,
          sdpMid: event.candidate.sdpMid,
          sdpMLineIndex: event.candidate.sdpMLineIndex,
        };
      const candidate = callCandidate(cand);
      if (candidate) sendCall(state.session, { event: 'media_signal', call_id: state.id, signal: 'candidate', candidate }).catch(() => {});
    };
    const media = await acquireCallMedia(state.video, () => ownsCall(state, pc));
    if (!ownsCall(state, pc)) { stopCallStream(media.stream); pc.close(); return; }
    state.stream = media.stream;
    state.receiveOnly = Boolean(media.receiveOnly);
    if (state.video && !media.video) state.video = false;
    if (state.stream) {
      for (const track of state.stream.getTracks()) pc.addTrack(track, state.stream);
    } else if (!incoming) {
      if (typeof state.pc.addTransceiver === 'function') {
        state.pc.addTransceiver('audio', { direction: 'recvonly' });
        if (state.video) state.pc.addTransceiver('video', { direction: 'recvonly' });
      }
    }
    if (state.receiveOnly) {
      toast((media.why || 'No microphone was found on this device.') + ' You can still listen to the call.');
    }
    pc.ontrack = (event) => {
      if (!ownsCall(state, pc)) return;
      if (event.streams && event.streams[0]) {
        state.remoteStream = event.streams[0];
      } else if (event.track) {
        if (!state.remoteStream) state.remoteStream = new MediaStream();
        if (!state.remoteStream.getTracks().some((t) => t.id === event.track.id)) {
          state.remoteStream.addTrack(event.track);
        }
      }
      callPanel(state);
    };
    const onPeerState = () => {
      if (!ownsCall(state, pc)) return;
      const cs = pc.connectionState;
      const ics = pc.iceConnectionState;
      if (cs === 'connected' || ics === 'connected' || ics === 'completed') {
        if (!state.connectedAt) {
          state.status = 'Connected';
          state.connectedAt = Date.now();
          callPanel(state);
        }
      } else if (cs === 'failed' || ics === 'failed') {
        toast(iceServers().length ? 'The call could not connect.' : 'The call could not connect. If you are on different networks, add a call helper server in Settings.', { error: true });
        hangup(state.session, true, state);
      }
    };
    state.pc.onconnectionstatechange = onPeerState;
    state.pc.oniceconnectionstatechange = onPeerState;
    if (state.stream) startCallMeter(state);
    else {
      state.meterTimer = setInterval(() => {
        if (!ownsCall(state, pc)) return;
        if (state.connectedAt) {
          const el = document.getElementById('call-timer');
          if (el) el.textContent = 'Connected · ' + formatDuration((Date.now() - state.connectedAt) / 1000);
        }
      }, 500);
    }
  }

  async function startCall(c, video) {
    if (!c.session) return;
    if (looksLikeServer(c)) { toast(SERVER_CALL_HINT); return; }
    if (callsInBrowser()) {
      try { await native('open_call_in_browser', { session: c.session, video, answer: false }); toast('Your browser is opening the call.'); }
      catch (error) { toast(String(error), { error: true }); }
      return;
    }
    pruneCallInbox();
    if (calls.has(c.session) || calls.size >= MAX_BROWSER_CALLS) return;
    const state = { session: c.session, name: c.name, key: c.key, video, status: 'Calling…', pendingCandidates: [] };
    calls.set(c.session, state);
    try {
      state.id = newCallId();
      await makePeer(state, { incoming: false });
      if (!ownsCall(state)) return;
      const pc = state.pc;
      callPanel(state);
      const offer = await pc.createOffer();
      if (!ownsCall(state, pc)) return;
      await pc.setLocalDescription(offer);
      if (!ownsCall(state, pc)) return;
      await gathered(pc);
      if (!ownsCall(state, pc)) return;
      await sendCall(c.session, { event: 'media_signal', call_id: state.id, signal: 'offer', sdp: pc.localDescription.sdp });
      if (!ownsCall(state, pc)) return;
      await sendCall(c.session, { event: 'call_state', call_id: state.id, state: 'invite', audio: true, video: state.video });
    } catch (error) {
      if (!ownsCall(state)) return;
      toast(mediaError(error), { error: true });
      hangup(c.session, true, state);
    }
  }

  function mediaError(error, fallback = 'The call could not start. Try again.') {
    if (error && (error.name === 'NotAllowedError' || error.name === 'SecurityError')) return 'Allow the camera and microphone for AutoYou Connect, then try again.';
    if (error && (error.name === 'NotFoundError' || error.name === 'OverconstrainedError' || /invalid constraint/i.test(String(error.message || '')))) return 'No microphone or camera was found.';
    if (error && error.name === 'NotReadableError') return 'Another app is using the microphone or camera. Close it, then try again.';
    // Only our own errors are written for people; the browser's are technical.
    return error instanceof ApiError ? error.message : fallback;
  }

  async function acceptCall(session, { fromLaunch = false } = {}) {
    const state = calls.get(session);
    if (!state || !state.offer || state.accepting || state.pc) return;
    state.accepting = true;
    state.autoAccept = false;
    closeIncoming();
    try {
      await makePeer(state, { incoming: true });
      if (!ownsCall(state)) return;
      const pc = state.pc;
      state.status = 'Connecting…';
      callPanel(state);
      await pc.setRemoteDescription({ type: 'offer', sdp: state.offer });
      if (!ownsCall(state, pc)) return;
      state.remoteDescSet = true;
      await flushPendingCandidates(state);
      if (!ownsCall(state, pc)) return;
      if (state.receiveOnly && typeof state.pc.getTransceivers === 'function') {
        for (const t of state.pc.getTransceivers()) {
          if (t.receiver?.track?.kind === 'audio' && !t.sender?.track) t.direction = 'recvonly';
        }
      }
      const answer = await pc.createAnswer();
      if (!ownsCall(state, pc)) return;
      await pc.setLocalDescription(answer);
      if (!ownsCall(state, pc)) return;
      await gathered(pc);
      if (!ownsCall(state, pc)) return;
      await sendCall(session, { event: 'media_signal', call_id: state.id, signal: 'answer', sdp: pc.localDescription.sdp });
      if (!ownsCall(state, pc)) return;
      await sendCall(session, { event: 'call_state', call_id: state.id, state: 'accepted', audio: true, video: state.video });
      state.accepting = false;
    } catch (error) {
      state.accepting = false;
      if (!ownsCall(state)) return;
      if (fromLaunch && error && (error.name === 'NotAllowedError' || error.name === 'SecurityError')) {
        if (state.stream) state.stream.getTracks().forEach((t) => t.stop());
        if (state.pc) state.pc.close();
        state.stream = null;
        state.pc = null;
        state.remoteDescSet = false;
        closeCallPanel(state);
        toast('Click Accept to allow your microphone and join the call.');
        showIncoming(state);
        return;
      }
      toast(mediaError(error), { error: true });
      declineCall(session);
    }
  }

  function declineCall(session, expected) {
    const state = calls.get(session);
    if (expected && state !== expected) return;
    closeIncoming();
    if (state && state.id) sendCall(session, { event: 'call_state', call_id: state.id, state: 'declined' }).catch(() => {});
    hangup(session, false, state);
  }

  function hangup(session, notify, expected) {
    const state = calls.get(session);
    if (expected && state !== expected) return;
    if (!state) { if (!calls.size) closeCallPanel(); return; }
    state.ended = true;
    calls.delete(session);
    if (state.id) rememberFinishedCall(session, state.id);
    if (notify && state.id && state.pc) sendCall(session, { event: 'call_state', call_id: state.id, state: 'ended' }).catch(() => {});
    clearInterval(state.meterTimer);
    if (state.audioCtx) state.audioCtx.close().catch(() => {});
    if (state.displayStream) state.displayStream.getTracks().forEach((t) => t.stop());
    if (state.stream) state.stream.getTracks().forEach((t) => t.stop());
    if (state.pc) {
      state.pc.onicecandidate = null;
      state.pc.ontrack = null;
      state.pc.onconnectionstatechange = null;
      state.pc.oniceconnectionstatechange = null;
      state.pc.close();
      state.pc = null;
    }
    state.pendingCandidates = [];
    state.remoteStream = null;
    if (state.localEl) state.localEl.srcObject = null;
    if (state.remoteEl) state.remoteEl.srcObject = null;
    closeCallPanel(state);
  }

  function toggleTrack(state, kind) {
    if (!ownsCall(state) || !state.stream) return;
    const tracks = kind === 'audio' ? state.stream.getAudioTracks() : state.stream.getVideoTracks();
    for (const t of tracks) t.enabled = !t.enabled;
    callPanel(state);
    sendCall(state.session, { event: 'mute_state', call_id: state.id,
      audio_muted: !state.stream.getAudioTracks().some((t) => t.enabled), video_muted: !state.stream.getVideoTracks().some((t) => t.enabled) }).catch(() => {});
  }

  let incoming = null;
  function closeIncoming() { if (incoming) { const d = incoming; incoming = null; d.close(); } }
  function showIncoming(state) {
    if (!ownsCall(state)) return;
    closeIncoming();
    incoming = dialog((box, api2) => {
      const answer = callsInBrowser()
        ? button('Answer in browser', { kind: 'primary', iconName: state.video ? 'video' : 'phone', onclick: async () => {
          if (!ownsCall(state) || state.openingBrowser) return;
          state.openingBrowser = true;
          try {
            await native('open_call_in_browser', { session: state.session, video: state.video, answer: true, callId: state.id });
            if (ownsCall(state)) api2.close();
          } catch (error) {
            if (ownsCall(state)) toast(String(error), { error: true });
          } finally {
            state.openingBrowser = false;
          }
        } })
        : button('Accept', { kind: 'primary', iconName: state.video ? 'video' : 'phone', onclick: () => { if (ownsCall(state)) acceptCall(state.session); } });
      append(box, [h('div', { style: 'display:grid;justify-items:center;gap:12px;text-align:center' },
        h('span', { class: 'ring-in', style: 'border-radius:50%' }, avatar(state.name, state.key, { size: 'lg' })),
        h('h2', { text: state.name + ' is calling' }), h('p', { class: 'muted', text: state.video ? 'Video call' : 'Voice call' })),
      h('div', { class: 'dialog-foot', style: 'justify-content:center' }, button('Decline', { kind: 'danger', iconName: 'hangup', onclick: () => declineCall(state.session, state) }), answer)]);
    }, { dismissible: false, label: 'Incoming call' });
  }

  function onCallEvent(event) {
    const session = event.session; const ev = event.event || {};
    if (!session || typeof ev.call_id !== 'string' || !ev.call_id.length || ev.call_id.length > 128) return;
    pruneCallInbox();
    if (finishedCalls.has(callKey(session, ev.call_id))) return;
    const c = connections().find((x) => x.session === session) || { name: event.name || 'Someone', key: event.remote };
    let state = calls.get(session);
    if (state && state.id !== ev.call_id) {
      if (state.pendingOnly && (ev.signal === 'offer' || ev.state === 'invite')) {
        state.pendingCandidates.length = 0;
        calls.delete(session);
        state = null;
      } else {
        if (ev.signal === 'offer' || ev.state === 'invite') {
          sendCall(session, { event: 'call_state', call_id: ev.call_id, state: 'busy' }).catch(() => {});
        }
        return;
      }
    }
    const incomingState = (pendingOnly) => {
      if (calls.size >= MAX_BROWSER_CALLS) return null;
      const value = { session, name: c.name, key: c.key, video: false, status: 'Ringing', id: ev.call_id,
        pendingCandidates: [], pendingOnly, expiresAt: Date.now() + 30000 };
      calls.set(session, value);
      return value;
    };
    if (ev.event === 'media_signal' && ev.signal === 'offer') {
      if (typeof ev.sdp !== 'string' || !ev.sdp.length || ev.sdp.length > 256 * 1024) return;
      if (!state) state = incomingState(false);
      if (!state || state.pc || state.accepting) return;
      state.pendingOnly = false;
      state.offer = ev.sdp;
      if (state.autoAccept && !state.pc && !state.accepting) {
        acceptCall(session, { fromLaunch: true });
      }
    } else if (ev.event === 'media_signal' && ev.signal === 'answer' && state && state.pc) {
      if (state.remoteDescSet || state.answerPending || typeof ev.sdp !== 'string' || !ev.sdp.length || ev.sdp.length > 256 * 1024) return;
      const pc = state.pc;
      state.answerPending = true;
      return pc.setRemoteDescription({ type: 'answer', sdp: ev.sdp })
        .then(() => {
          if (!ownsCall(state, pc)) return;
          state.remoteDescSet = true;
          return flushPendingCandidates(state);
        })
        .catch((error) => { if (ownsCall(state, pc)) toast(mediaError(error), { error: true }); })
        .finally(() => { state.answerPending = false; });
    } else if (ev.event === 'media_signal' && ev.signal === 'candidate') {
      const candidate = callCandidate(ev.candidate);
      if (!candidate) return;
      if (!state) state = incomingState(true);
      if (!state) return;
      state.pendingCandidates = state.pendingCandidates || [];
      if (state.pendingCandidates.length < MAX_CALL_CANDIDATES) state.pendingCandidates.push(candidate);
      if (state.pc && state.remoteDescSet) return flushPendingCandidates(state);
    } else if (ev.event === 'call_state') {
      if (ev.state === 'invite') {
        if (!state) state = incomingState(false);
        if (!state) return;
        state.pendingOnly = false;
        state.video = Boolean(ev.video);
        if (!state.pc && !state.autoAccept) showIncoming(state);
      } else if (ev.state === 'accepted' && state) {
        state.status = 'Connecting…'; callPanel(state);
      } else if (['declined', 'ended', 'busy'].includes(ev.state)) {
        rememberFinishedCall(session, ev.call_id);
        if (!state) return;
        if (state) toast(state.name + (ev.state === 'declined' ? ' declined the call.' : ev.state === 'busy' ? ' is busy.' : ' ended the call.'));
        closeIncoming(); hangup(session, false, state);
      }
    }
  }

  function handleLaunch() {
    if (launch.call) {
      const session = Number(launch.call);
      const c = connections().find((x) => x.session === session);
      launch.call = null;
      if (c) { go('/c/' + encodeURIComponent(c.id)); startCall(c, launch.video); }
    } else if (launch.answer) {
      const session = Number(launch.answer);
      const answerId = launch.answerId;
      launch.answer = null;
      launch.answerId = null;
      if (!answerId) { toast('That call has ended.', { error: true }); return; }
      const pending = (S.pending_calls || {})[String(session)] || [];
      for (const ev of pending) if (ev.call_id === answerId) onCallEvent({ session, event: ev });
      const state = calls.get(session);
      if (state && state.id === answerId) {
        const c = connections().find((x) => x.session === session);
        if (c) go('/c/' + encodeURIComponent(c.id));
        closeIncoming();
        if (state.offer) {
          acceptCall(session, { fromLaunch: true });
        } else {
          state.autoAccept = true;
          state.status = 'Connecting…';
          callPanel(state);
        }
      } else {
        toast('That call has ended.', { error: true });
      }
    }
  }

  // ---------- Events ----------
  function onEvent(event) {
    switch (event.type) {
      case 'agent-update':
        refreshSoon();
        if (!dialogStack.length) toast('A shared agent has an update.');
        break;
      case 'model-preview':
        modelPreviews.get(event.stream_id)?.(event.thinking ? 'Thinking…' : event.text);
        break;
      case 'chat-preview': {
        const id = event.conversation;
        const key = JSON.stringify([id, event.request]);
        previews.set(key, { id, text: event.text });
        if (previews.size > 32) previews.delete(previews.keys().next().value);
        if (route.name !== 'convo' || route.id !== id || route.tab !== 'chat') break;
        const body = document.getElementById('convo-body');
        const wrap = body?.querySelector('.messages');
        if (userBusy() || dialogStack.length) { renderPending = true; break; }
        if (!wrap) { render(); break; }
        const follow = body.scrollHeight - body.scrollTop - body.clientHeight < 80;
        const old = Array.from(wrap.children).find(row => row.dataset.preview === key);
        if (old) { old.previewText = event.text; old.replaceChildren(AutoYouRich.render(event.text)); }
        else wrap.append(previewRow(key, event.text));
        if (follow) body.scrollTop = body.scrollHeight;
        break;
      }
      case 'chat': {
        const id = event.conversation;
        if (event.message.request) {
          const key = JSON.stringify([id, event.message.request]);
          previews.delete(key);
        }
        if (event.message?.attachment?.id) transfersById.set(event.message.attachment.id, event.message.attachment);
        if (Array.isArray(messages[id])) {
          const tid = event.message?.attachment?.id;
          const existingIdx = tid ? messages[id].findIndex((m) => m.attachment?.id === tid) : -1;
          if (existingIdx >= 0) messages[id][existingIdx] = event.message;
          else messages[id].push(event.message);
        }
        const viewing = route.name === 'convo' && route.id === id && document.visibilityState === 'visible';
        if (!event.message.mine && !viewing) unread[id] = (unread[id] || 0) + 1;
        if (route.name === 'convo' && route.id === id && route.tab === 'chat') {
          const body = document.getElementById('convo-body');
          const atBottom = !body || body.scrollHeight - body.scrollTop - body.clientHeight < 80;
          if (dialogStack.length || userBusy()) renderPending = true; else render();
          if (!atBottom && !event.message.mine) toast('New message from ' + event.message.from_name);
        } else {
          renderNav();
          if (!event.message.mine && route.name === 'home') render();
        }
        break;
      }
      case 'relay-failed':
        toast('Some members missed the last message or file. Check their connections.', {error:true});
        break;
      case 'transfer': {
        const t = event.transfer;
        if (!t || !t.id) break;
        const previous = transfersById.get(t.id);
        transfersById.set(t.id, t);
        if (Array.isArray(messages[t.conversation])) {
          const idx = messages[t.conversation].findIndex((m) => m.attachment?.id === t.id);
          if (idx >= 0) messages[t.conversation][idx].attachment = t;
        }
        const changed = previous?.status !== t.status;
        if (changed) renderNav();
        else renderTransferSummary();
        const existingCard = document.querySelector(`[data-transfer-id="${CSS.escape(t.id)}"]`);
        if (existingCard && (t.status === 'sending' || t.status === 'receiving')) {
          const pct = t.size ? Math.min(100, Math.round(((t.transferred || 0) / t.size) * 100)) : 0;
          const bar = existingCard.querySelector('.progress-fill');
          if (bar) bar.style.width = pct + '%';
          const meta = existingCard.querySelector('.transfer-meta');
          if (meta) meta.textContent = [t.direction === 'upload' ? 'Sent' : 'Received', formatBytes(t.size), t.speed_bps ? formatBytes(t.speed_bps) + '/s' : null, clock(t.at_ms)].filter(Boolean).join(' · ');
          const sub = existingCard.querySelector('.att-sub');
          if (sub) sub.textContent = [formatBytes(t.size), pct + '%', t.speed_bps ? formatBytes(t.speed_bps) + '/s' : null].filter(Boolean).join(' · ');
        } else if (!changed) break;
        else if (route.name === 'convo' && route.id === t.conversation) {
          if (userBusy() || dialogStack.length) renderPending = true; else render();
        } else if (route.name === 'home') {
          if (userBusy() || dialogStack.length) renderPending = true; else render();
        }
        break;
      }
      case 'file-drop': {
        if (event.state === 'enter') {
          const c = route.name === 'convo' ? findConnection(route.id) : null;
          showDropzone(true, c ? `Drop to send to ${c.name}` : 'Drop files or media to send');
        } else if (event.state === 'leave') {
          showDropzone(false);
        } else if (event.state === 'drop') {
          showDropzone(false);
          const paths = event.paths || [];
          if (paths.length) {
            resolveDropTarget().then(async (target) => {
              if (!target) return;
              for (const p of paths) await sendLocalPath(target, p);
            });
          }
        }
        break;
      }
      case 'pap_approval':
        toast('Needs your approval: ' + (event.approval?.summary || 'a request to one of your agents'));
        refreshSoon();
        break;
      case 'pap_approval_result':
        if (event.status === 'failed') toast(event.message || 'The server did not record this decision.', { error: true });
        refreshSoon();
        break;
      case 'pap_peer_approval_result': {
        const waiting = waitingPapRequest;
        if (waiting && event.payload?.approval_id === waiting.id) {
          waitingPapRequest = null;
          waiting.answer(event.payload.status);
        }
        break;
      }
      case 'palette': if (!dialogStack.length) openPalette(); break;
      case 'call': onCallEvent(event); break;
      case 'link': if (!dialogStack.length || event.link) openJoin(event.link || ''); break;
      case 'invite': if (!dialogStack.length) openInvite(); break;
      case 'toast': toast(event.message || ''); break;
      case 'navigate': go(event.path || '/home'); break;
      case 'session':
        if (event.pairing_mode === 'peer_link' && event.remote) {
          refresh(true).then(() => {
            while (dialogStack.length) { const d = dialogStack[dialogStack.length - 1]; d.close(); }
            toast('Peer Link connected.');
            // While this device hosts a space, everyone connected to it is in that conversation.
            go('/c/' + encodeURIComponent(!findConnection(event.remote) && hostsSpace() ? MY_SPACE : event.remote));
          });
        } else {
          refreshSoon();
        }
        break;
      case 'closed':
        if (calls.has(event.session)) hangup(event.session, false);
        refreshSoon(); break;
      default: refreshSoon();
    }
  }

  // ---------- Start ----------
  async function init() {
    setTheme(safeLocal('get', 'ayc-theme'));
    try {
      const response = await fetch('icons.svg');
      document.getElementById('icons').innerHTML = await response.text();
    } catch { /* decorative */ }
    if (TAURI) { try { platform = Object.assign({ desktop: true }, await native('platform')); } catch { platform.desktop = true; } }
    if (!TAURI && !token) {
      document.getElementById('main').replaceChildren(h('div', { class: 'page' }, h('div', { class: 'empty' },
        h('h2', { text: 'Open this page from AutoYou Connect' }),
        h('p', { text: 'For your security, this page only works from the link AutoYou Connect opens.' }))));
      return;
    }
    const paletteBtn = document.getElementById('btn-palette');
    if (paletteBtn) paletteBtn.addEventListener('click', openPalette);
    for (const el of document.querySelectorAll('[data-action="invite"]')) el.addEventListener('click', openInvite);
    for (const el of document.querySelectorAll('[data-action="join"]')) el.addEventListener('click', () => openJoin());
    window.addEventListener('hashchange', () => { parseRoute(); render(); });
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState !== 'visible') return;
      if (route.name === 'convo') { unread[route.id] = 0; renderNav(); }
      refreshCloudSignIn();
    });
    window.addEventListener('focus', refreshCloudSignIn);
    parseRoute();
    listen(onEvent);
    if (TAURI && platform.desktop && !platform.store) {
      try {
        const { mountDesktop } = await import('./desktop.js');
        desktopSharing = mountDesktop({ native, h, button, busy, dialog, dialogHead, toast, findConnection });
      } catch { toast('Desktop sharing could not load.', { error: true }); }
    }
    await refresh(true);
    if (S) handleLaunch();
    // Native shells pass an invitation with the short-lived UI fragment.
    // Only populate the normal review dialog. Never invoke join on launch.
    const invitation = hashParams.get('join');
    hashParams.delete('join');
    if (S && invitation && invitation.length <= 131072 && /^(ay:\/\/[pcal]#|autoyou-connect:\/\/(connect|pap)#t=)/.test(invitation)) {
      openJoin(invitation);
    }
    if (TAURI) { try { const pending = await native('take_pending_link'); if (pending) openJoin(pending); } catch { /* none */ } }
    setInterval(() => { if (document.visibilityState === 'visible' && !dialogStack.length) refreshSoon(); }, 5000);
  }
  init();
})();
