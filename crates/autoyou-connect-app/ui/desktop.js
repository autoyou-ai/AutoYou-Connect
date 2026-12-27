// SPDX-License-Identifier: Apache-2.0
// Loaded by the packaged window only. Rust owns authorization, the session,
// capture, audio, and dispatch to the OS. This view never opens a socket.
export function mountDesktop({ native, h, button, busy, dialog, dialogHead, toast, findConnection }) {
  const call = (action, body = {}) => native('desktop_action', { action, body });
  const warn = (error) => toast(String(error.message || error), { error: true });
  const check = () => h('input', { type: 'checkbox' });
  const row = (input, text) => h('label', { class: 'desk-choice' }, input, text);
  let panel, current, version = 0;
  const identity = ({ session, source }) => ({ session, source });

  async function offer(c) {
    if (current) { toast('End the current desktop session first.'); return; }
    const peer = { peer: c.id, session: c.session };
    try {
      const { items, control } = await call('displays', peer);
      if (!items.length) throw new Error('No displays available. Check screen recording permissions.');
      dialog((box, d) => {
        const screen = h('select', { 'aria-label': 'Display' },
          items.map(({ id, label }) => h('option', { value: id, text: label })));
        const audio = check(), input = check();
        input.disabled = !control;
        const send = button('Invite to view', { kind: 'primary', onclick: () => busy(send, async () => {
          try {
            const next = await call('offer', { ...peer, display: screen.value, control: input.checked, audio: audio.checked });
            d.close();
            update(next);
          } catch (error) { warn(error); }
        }) });
        box.append(
          dialogHead('Share desktop with ' + c.name + '?', 'They will see everything on this display, including notifications.', d),
          h('code', { class: 'desk-id', text: c.id }),
          h('label', { class: 'desk-picker' }, 'Display', screen),
          row(audio, 'Include computer sound from all apps'),
          row(input, 'Allow control of this computer with the keyboard and pointer'),
          h('p', { class: 'muted', text: control
            ? 'Only allow someone you trust. They can open files, run programs and make changes across the computer.'
            : 'View only. To offer control, enable Remote control in Devices > Permissions, save and reconnect.' }),
          h('div', { class: 'dialog-foot' }, button('Cancel', { onclick: () => d.close() }), send)
        );
      }, { label: 'Share desktop' });
    } catch (error) { warn(error); }
  }

  async function end(s) {
    try { await call('stop', identity(s)); }
    catch (error) { warn(error); }
    if (current === s) update(null);
  }

  function update(next) {
    if (next?.mode === current?.mode && next?.source === current?.source && next?.session === current?.session) return;
    version++;
    const old = current;
    panel?.dispose();
    panel = null;
    current = next;
    if (!next) {
      if (old) toast(old.mode === 'offering' ? 'Desktop invitation ended.' : 'Desktop sharing ended.');
      return;
    }
    const name = findConnection(next.peer)?.name || next.peer.slice(0, 12);
    if (next.mode === 'viewing') {
      panel = viewer(next, name);
      return;
    }
    const stop = () => end(next);
    const guest = next.mode === 'invited';
    const active = next.mode === 'hosting';
    const title = guest ? name + ' invited you to view their desktop'
      : active ? 'Sharing your desktop with ' + name : 'Waiting for ' + name + ' to accept';
    const sound = check();
    const root = h('aside', { class: 'desk-notice', 'aria-live': 'polite' },
      h('strong', { text: title }),
      h('code', { class: 'desk-id', text: next.peer }),
      h('span', { text: (next.control ? 'Computer control allowed' : 'View only') +
        (!guest && next.audio ? ' / Computer sound' : '') }),
      guest && next.audio ? row(sound, 'Listen to computer sound') : null,
      h('div', { class: 'btn-row' },
        button(guest ? 'Decline' : active ? 'Stop sharing' : 'Cancel', { kind: 'danger solid', onclick: stop }),
        guest ? button('View desktop', { kind: 'primary', onclick: async () => {
          try {
            const state = await call('accept', { ...identity(next), listen: sound.checked });
            if (current === next) update(state);
          } catch (error) { warn(error); }
        } }) : null));
    document.body.append(root);
    panel = { dispose: () => root.remove() };
  }

  function viewer(s, name) {
    const id = identity(s);
    const img = h('img', { alt: 'Shared desktop of ' + name, draggable: 'false', tabindex: '0' });
    const wait = h('p', { class: 'desk-wait', text: 'Waiting for the first frame...' });
    const view = h('div', { class: 'desk-viewport' }, wait, img);
    const zoomLabel = h('output');
    let zoom = 1, url, timer, controlling = false, pointer = null;
    const keys = new Map();
    const toggle = button('Take control', { kind: 'primary', disabled: true, onclick: () => control(!controlling) });
    const zoomButton = (label, value) => button(label, { size: 'sm', onclick: () => resize(value ? zoom * value : 1) });
    const toolbar = h('div', { class: 'desk-tools' },
      h('strong', { class: 'grow', text: name + (s.audio ? ' / Sound on' : '') }),
      zoomButton('Zoom out', 0.8), zoomLabel, zoomButton('Zoom in', 1.25), zoomButton('Fit', 0),
      s.control ? toggle : h('span', { text: 'View only' }),
      button('Leave', { kind: 'danger solid', onclick: () => end(s) }));
    const root = h('section', { class: 'desk-viewer', 'aria-label': 'Remote desktop' }, toolbar, view);
    document.body.append(root);

    function resize(value) {
      zoom = Math.max(1, Math.min(5, value));
      zoomLabel.textContent = Math.round(100 * zoom) + '%';
      if (!img.naturalWidth) return;
      const fit = Math.min(view.clientWidth / img.naturalWidth, view.clientHeight / img.naturalHeight);
      img.style.width = Math.max(1, Math.floor(fit * img.naturalWidth * zoom)) + 'px';
    }
    const observer = new ResizeObserver(() => resize(zoom));
    observer.observe(view);
    img.onload = () => { wait.remove(); toggle.disabled = false; resize(zoom); };
    img.onerror = () => { warn('Cannot display the received frame.'); end(s); };
    async function paint() {
      try {
        const bytes = await native('desktop_frame', id);
        if (current !== s) return;
        if (bytes?.byteLength || bytes?.length) {
          const previous = url;
          url = URL.createObjectURL(new Blob([new Uint8Array(bytes)], { type: 'image/jpeg' }));
          img.src = url;
          if (previous) URL.revokeObjectURL(previous);
        }
        timer = setTimeout(paint, 55);
      } catch (error) { if (current === s) { warn(error); end(s); } }
    }

    // Keep transitions in order and collapse adjacent motion updates.
    let sending = false;
    const queue = [];
    async function send(input) {
      if (current !== s) return;
      if (input.input_type === 'move' && queue.at(-1)?.input_type === 'move') queue.pop();
      if (queue.length >= 24) { queue.length = 0; warn('Input stalled. Sharing stopped.'); end(s); return; }
      queue.push(input);
      if (sending) return;
      sending = true;
      try {
        while (queue.length && current === s) await call('input', { ...id, input: queue.shift() });
      } catch (error) { if (current === s) { warn(error); end(s); } }
      finally { sending = false; }
    }
    function control(on) {
      if (!s.control || controlling === on) return;
      controlling = on;
      keys.clear();
      pointer = null;
      img.classList.toggle('controlling', on);
      toggle.textContent = on ? 'Release (Esc)' : 'Take control';
      send(on ? { event: 'remote_desktop_control', action: 'start', fullscreen: true, mode: 'desktop', touch_mode: 'direct' }
        : { event: 'remote_desktop_control', action: 'stop' });
      if (on) img.focus({ preventScroll: true });
    }
    function point(event) {
      const r = img.getBoundingClientRect();
      const unit = (x) => Math.max(0, Math.min(1, x));
      return { x: unit((event.clientX - r.left) / r.width), y: unit((event.clientY - r.top) / r.height) };
    }
    const mouse = (input_type, fields) => send({ event: 'remote_desktop_input', input_type, ...fields });
    img.oncontextmenu = (e) => e.preventDefault();
    img.onpointerdown = (e) => {
      if (!controlling || !e.isPrimary || pointer !== null || ![0, 1, 2].includes(e.button)) return;
      e.preventDefault();
      img.focus({ preventScroll: true });
      img.setPointerCapture(e.pointerId);
      pointer = { id: e.pointerId, button: ['left', 'middle', 'right'][e.button] };
      mouse('button', { button: pointer.button, phase: 'down', ...point(e) });
    };
    img.onpointermove = (e) => {
      if (controlling && e.isPrimary && (!pointer || pointer.id === e.pointerId)) {
        mouse('move', { coordinate_mode: 'absolute', ...point(e) });
      }
    };
    img.onpointerup = (e) => {
      if (controlling && pointer?.id === e.pointerId) {
        mouse('button', { button: pointer.button, phase: 'up', ...point(e) });
        pointer = null;
      }
    };
    img.onlostpointercapture = img.onpointercancel = (e) => { if (pointer?.id === e.pointerId) control(false); };
    img.addEventListener('wheel', (e) => {
      if (e.ctrlKey) { e.preventDefault(); resize(zoom * (e.deltaY < 0 ? 1.1 : 1 / 1.1)); return; }
      if (!controlling) return;
      e.preventDefault();
      const delta = (v) => Math.max(-10, Math.min(10, e.deltaMode ? v : v / 80));
      const dx = delta(e.deltaX), dy = delta(e.deltaY);
      if (Math.max(Math.abs(dx), Math.abs(dy)) < 0.001) return;
      mouse('move', { coordinate_mode: 'absolute', ...point(e) });
      mouse('scroll', { dx, dy });
    }, { passive: false });
    function keyboard(e) {
      if (!controlling) return;
      e.preventDefault();
      e.stopPropagation();
      if (e.key === 'Escape') { control(false); return; }
      if (e.repeat || e.isComposing) return;
      const code = e.code || e.key;
      const down = e.type === 'keydown';
      const key = down ? e.key === ' ' ? 'Space' : /^[A-Z]$/.test(e.key) ? e.key.toLowerCase() : e.key : keys.get(code);
      if (!key || (Array.from(key).length !== 1 && !/^(Shift|Control|Alt|Meta|Enter|Backspace|Tab|Space|Delete|Home|End|PageUp|PageDown|Arrow(Up|Down|Left|Right)|F([1-9]|1[012]))$/.test(key))) return;
      if (down) keys.set(code, key); else keys.delete(code);
      send({ event: 'remote_desktop_keyboard', action: 'key', phase: down ? 'down' : 'up', key });
    }
    img.onkeydown = img.onkeyup = keyboard;
    const blur = () => control(false);
    window.addEventListener('blur', blur);
    img.onblur = () => { if (!toggle.matches(':active')) blur(); };
    // Keep focus on the image until a release click has been processed.
    toggle.onmousedown = (event) => event.preventDefault();
    paint();
    return { dispose() {
      window.removeEventListener('blur', blur);
      img.onload = img.onerror = img.onblur = null;
      observer.disconnect();
      clearTimeout(timer);
      if (url) URL.revokeObjectURL(url);
      root.remove();
    } };
  }

  async function poll() {
    const last = version;
    try {
      const next = await call('status');
      if (last === version) update(next);
    } catch (error) {
      if (current) { warn(error); await end(current); }
    }
    setTimeout(poll, 650);
  }
  window.addEventListener('pagehide', () => { if (current) call('stop', identity(current)).catch(() => {}); });
  poll();
  return { offer };
}
