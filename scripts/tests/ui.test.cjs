'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const vm = require('node:vm');

const source = path => readFileSync(resolve(__dirname, '../..', path), 'utf8').replace(/\r\n/g, '\n');
const dashboard = source('crates/autoyou-connect-app/ui/app.js');
const extension = source('platforms/chrome/extension/connect.js');

// Run the shipped functions in a browser-like context with deterministic media and DOM stubs.
function load(script, start, end, name, mocks = {}) {
  const i = script.indexOf(start);
  const j = script.indexOf(end, i + start.length);
  assert.ok(i >= 0 && j > i, name);
  return vm.runInNewContext(script.slice(i, j) + '\n' + name, mocks);
}

test('a first visit to Devices and questions only shows the empty list', async () => {
  // Native append converts non-nodes (including null) to visible text.
  function element(tag, props = {}, ...children) {
    return {
      tag, isConnected: true, children: children.filter(c => c != null),
      append(...items) { this.children.push(...items.map(c => c?.tag ? c : String(c))); },
      replaceChildren(...items) { this.children = []; this.append(...items); },
      text: props.text,
    };
  }
  const main = element('main');
  const errors = [];
  const render = load(dashboard, 'function renderAgents(', 'const themes =', 'renderAgents', {
    h: element, button: () => element('button'), S: {}, agentsTab: 'peers', papFullCache: null,
    api: async () => ({ offline_peers: [] }), toast: text => errors.push(text),
  });
  render(main);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(errors, []);
  const body = main.children[0].children.at(-1);
  assert.deepEqual(body.children.map(c => c?.tag || c), ['ul']);
  assert.match(body.children[0].children[0].text, /No paired devices yet/);
});

test('stopping a retry preserves the computer and a disconnected device offers Connect', async () => {
  const requests = [];
  const render = load(dashboard, 'function statusBanner(', 'function moreMenu(', 'statusBanner', {
    isPeerLink: () => false, h: (tag, props, ...children) => ({ children }),
    button: label => ({ label }), busy: (_, work) => work(), refresh() {},
    api: async (command, { id }) => requests.push([command, id]),
  });
  for (const status of ['offline', 'connecting', 'paused']) {
    let actions;
    render({ kind: 'joined', id: 'synthetic-computer', status }, {
      append: banner => { actions = banner.children.filter(child => child?.label); },
    });
    const labels = status === 'paused' ? ['Connect'] : ['Stop reconnecting'];
    if (status === 'offline') labels.push('Reconnect now');
    assert.deepEqual(actions.map(btn => btn.label), labels);
    await actions[0].onclick();
    assert.deepEqual(requests.pop(), [status === 'paused' ? 'reconnect' : 'disconnect', 'synthetic-computer']);
  }
});

test('pairing controls follow the native adapter and Store capabilities', () => {
  const tabs = (state, platform) => load(dashboard, "const tabs = [\n      ['offline_pap'", 'if (!tabs.some',
    'tabs', { S: state, platform }).map(([id]) => id);
  const android = tabs({ bluetooth_available: false }, {});
  assert.ok(android.includes('local') && android.includes('cloud'));
  assert.ok(!android.includes('bluetooth'));
  const apple = tabs({ bluetooth_available: true }, { store: true });
  assert.ok(apple.includes('bluetooth') && !apple.includes('cloud'));
});

test('extension validates the canonical destination before sign-in', () => {
  const check = load(extension, 'function secureServer(', 'async function resolveCredentials(', 'secureServer',
    { URL, plainError: message => new Error(message) });
  assert.equal(check('https://EXAMPLE.ORG/'), 'https://example.org');
  for (const local of ['localhost', '127.0.0.1', '[::1]']) {
    assert.equal(check('http://' + local + ':8080/'), 'http://' + local + ':8080');
  }
  for (const address of ['http://example.org', 'http://localhost.example.org', 'http://localhost@example.org',
                         'https://user@example.org', 'https://example.org/?q=1', 'ftp://localhost']) {
    assert.throws(() => check(address));
  }
});

test('ending a call while permission is pending stops all acquired tracks', async () => {
  const state = { session: 'test-call', video: true };
  const calls = new Map([[state.session, state]]);
  let resolvePermission;
  const permission = new Promise(resolve => { resolvePermission = resolve; });
  const ownsCall = load(dashboard, 'function ownsCall(', 'function stopCallStream(', 'ownsCall', { calls });
  const stopCallStream = load(dashboard, 'function stopCallStream(', 'function callKey(', 'stopCallStream');
  let closed = false;
  const makePeer = load(dashboard, 'async function makePeer(', 'async function startCall(', 'makePeer', {
    S: { settings: { local_calls: true } }, calls, iceServers: () => [],
    RTCPeerConnection: class { close() { closed = true; } },
    acquireCallMedia: () => permission, ApiError: Error, ownsCall, stopCallStream,
  });
  const pending = makePeer(state);
  assert.ok(state.pc);
  calls.delete(state.session);
  let stopped = 0;
  resolvePermission({ stream: { getTracks: () => [1, 2].map(() => ({ stop: () => ++stopped })) } });
  await pending;
  assert.equal(closed, true);
  assert.equal(stopped, 2);
  assert.equal(state.stream, undefined);
});

test('progress-only updates preserve forms while status changes invalidate the view', () => {
  const signature = load(dashboard, 'function signature(', 'function userBusy(', 'signature');
  const item = { id: 'demo', status: 'sending', transferred: 1, speed_bps: 100 };
  assert.equal(signature([item]), signature([{ ...item, transferred: 2, speed_bps: 200 }]));
  assert.notEqual(signature([item]), signature([{ ...item, status: 'completed' }]));
});

test('clickable dashboard items have keyboard activation without intercepting child controls', () => {
  const listeners = {};
  const el = {
    addEventListener(type, fn) { listeners[type] = fn; },
    setAttribute(name, value) { this[name] = value; },
    matches: () => false, click: () => listeners.click()
  };
  const h = load(dashboard, 'function h(tag,', 'function append(', 'h',
    { document: { createElement: () => el }, append() {} });
  let clicks = 0;
  h('div', { onclick: () => ++clicks });
  assert.equal(el.tabIndex, 0);
  assert.equal(el.role, 'button');
  for (const key of ['Enter', ' ', 'Escape']) {
    for (const target of [el, {}]) listeners.keydown({ target, key, preventDefault() {} });
  }
  assert.equal(clicks, 2);
});

test('failed and interrupted transmissions release extension waiters', async () => {
  const map = new Map();
  const wait = load(extension, 'function timedReply(', 'function resetChannel(', 'timedReply',
    { setTimeout, clearTimeout, plainError: message => new Error(message) });
  await assert.rejects(wait(map, 'send', 1000, () => { throw new Error('closed'); }), /closed/);
  await assert.rejects(wait(map, 'timeout', 5, () => {}), /stopped answering/);
  const response = wait(map, 'reply', 1000, () => {});
  map.get('reply')('received');
  assert.equal(await response, 'received');
  assert.equal(map.size, 0);
});

test('only a complete, verified Chrome message receives its final acknowledgement', async () => {
  const { createHash } = require('node:crypto');
  const digest = bytes => createHash('sha256').update(bytes).digest('hex');
  const state = { dc: {}, reassembly: new Map() };
  const acks = [];
  const receive = load(extension, 'async function onInboundMessage(', 'async function sctpHttp(', 'onInboundMessage', {
    state, MAX_REPLY: 1024, sha256Hex: digest, TextDecoder, b64Decode: raw => Buffer.from(raw, 'base64'),
    sendEnvelope: async (kind, payload) => acks.push([kind, payload.chunk_index])
  });
  const body = Buffer.from('{"header":{"message_type":"test"}}');
  const chunk = (i, data, checksum = digest(body)) => JSON.stringify({
    header: { message_type: 'chunk' },
    payload: { original_message_id: 'fixture', chunk_data_b64: data.toString('base64') },
    chunk_info: { chunk_index: i, chunk_id: 'test', total_chunks: 2, total_size: body.length, chunk_size: data.length, checksum }
  });
  await receive(chunk(2, body));
  assert.equal(acks.length, 0);
  await receive(chunk(1, body.subarray(6)));
  await receive(chunk(0, body.subarray(0, 6)));
  assert.deepEqual(acks, [['chunk_ack', 1], ['chunk_ack', 0]]);
  await receive(chunk(0, body.subarray(0, 6), '0'.repeat(64)));
  await receive(chunk(1, body.subarray(6), '0'.repeat(64)));
  assert.equal(acks.length, 3);
  assert.equal(state.reassembly.size, 0);
});

test('extension blocks active MIME types from blob URLs', () => {
  const safeBlobType = load(extension, 'const SAFE_BLOB_TYPES =', 'function filterIceServers(', 'safeBlobType');
  for (const dangerous of ['text/html', 'image/svg+xml', 'application/xhtml+xml', 'text/javascript', 'text/html; charset=utf-8']) {
    assert.equal(safeBlobType(dangerous), 'application/octet-stream');
  }
  for (const allowed of ['image/png', 'audio/ogg', 'video/mp4', 'text/plain']) {
    assert.equal(safeBlobType(allowed), allowed);
  }
});

test('error toast text meets the 4.5 to 1 contrast threshold', () => {
  const css = source('crates/autoyou-connect-app/ui/app.css');
  const colors = css.match(/\.toast\.error\s*\{\s*background:\s*#([0-9a-f]{6});\s*color:\s*#fff;/i);
  assert.ok(colors);
  const rgb = colors[1].match(/../g).map(channel => parseInt(channel, 16) / 255)
    .map(c => c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  const luminance = rgb[0] * 0.2126 + rgb[1] * 0.7152 + rgb[2] * 0.0722;
  assert.ok(1.05 / (luminance + 0.05) >= 4.5);
});
