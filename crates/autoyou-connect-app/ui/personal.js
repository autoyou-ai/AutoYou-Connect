// SPDX-License-Identifier: Apache-2.0
// The browser and Tauri window share the same owner API. No model URLs,
// credentials or local file paths are provided by the other device.
'use strict';
window.createPersonalAgents = function ({ noOllamaModels, inferenceControls, streamed, h, button, icon, busy, dialog, dialogHead, confirmDialog,
  api, toast, avatar, plural, formatBytes, connections, refresh, getPeers, go }) {
  const call = (op, body = {}) => api('personal-agent', { op, ...body });
  const warn = (e) => toast(e.message || String(e), { error: true });
  const hint = (text) => h('p', { class: 'muted', text });
  const row = (...children) => h('div', { class: 'btn-row' }, children);
  const field = (label, input) => h('label', { class: 'pa-field' }, label, input);
  const option = (value, label, selected = false) => h('option', { value, selected }, label);
  const select = (label, entries, value) => h('select', { class: 'input', 'aria-label': label },
    entries.map(([id, name]) => option(id, name, id === value)));
  const action = (label, fn, opts = {}) => {
    const btn = button(label, opts);
    btn.onclick = () => busy(btn, fn).catch(warn);
    return btn;
  };
  const deviceName = (id) => connections().find((d) => d.id === id)?.name ||
    getPeers().find((p) => p.peer_id === id)?.peer_name || 'Device ' + id.slice(0, 8);
  const accessNames = { none: 'No access', view: 'View', edit: 'Edit and add', admin: 'Admin' };
  const sharedKey = /^connect_agent_[0-9a-f]{32}$/;
  const isShared = (a) => a && sharedKey.test(a.agent_name);
  const templates = [
    ['Blank', ''],
    ['Study buddy', 'Help me study the shared notes. Ask one short question at a time and explain any mistakes.'],
    ['Project guide', 'Use the shared project notes to answer questions. Mention which note you used. Say when a detail is missing.'],
    ['Game night', 'Explain the game rules in the notes. Help the group agree on a time using the shared events.']
  ];
  function configure(current, onSaved) {
    dialog((box, d) => {
      box.classList.add('pa-config');
      const creating = !current;
      const name = h('input', { class: 'input', maxlength: 64, autofocus: true, value: current?.display_name || '', placeholder: 'Byte Club' });
      const instructions = h('textarea', { class: 'input', rows: 2, maxlength: 2000, placeholder: 'How should the model answer?' });
      instructions.value = current?.instructions || '';
      const preset = select('Starting point', templates.map(([n]) => [n, n]));
      preset.onchange = async () => {
        if (instructions.value && !(await confirmDialog({ title: 'Replace instructions?', body: 'The template replaces only the instructions in this form.', confirm: 'Replace' }))) return;
        instructions.value = templates[preset.selectedIndex][1];
      };
      const provider = select('Local service', [['ollama', 'Ollama'], ['llama', 'llama.cpp']], current?.provider);
      const port = h('input', { class: 'input', type: 'number', min: 1024, max: 65535, value: current?.model?.port || (provider.value === 'llama' ? 8080 : 11434) });
      const model = select('Model', []);
      const options = inferenceControls(current?.model);
      const mode = select('Questions from devices', [['manual', 'I will reply'], ['auto', 'Let the model reply']], current?.auto ? 'auto' : 'manual');
      const help = hint('');
      const result = h('p', { class: 'pa-status', role: 'status' });
      let models = [], generation = 0;
      function setChoices(found, preferred) {
        models = found;
        model.replaceChildren(option('', 'No model'), ...found.map((m, i) => option(String(i), m.name, m.name === preferred)));
        model.onchange();
      }
      model.onchange = () => {
        options.refresh(model.value ? models[Number(model.value)] : null, Number(port.value), provider.value);
        mode.options[1].disabled = !model.value;
        if (!model.value) mode.value = 'manual';
      };
      const detect = async (preferred) => {
        const n = ++generation;
        const portNumber = Number(port.value);
        result.textContent = 'Looking on this computer...';
        try {
          const { models: found } = await call('models', { provider: provider.value, port: portNumber });
          if (n !== generation) return;
          setChoices(found, preferred || current?.model?.name);
          result.textContent = found.length ? 'Choose an installed model above.' :
            (provider.value === 'ollama' ? noOllamaModels : 'No models found on this port.');
        } catch (e) {
          if (n === generation) result.textContent = 'Start ' + (provider.value === 'llama' ? 'llama-server with a model' : 'Ollama') + ' and check the port. You can save without a model.';
        }
      };
      const tag = h('input', { class: 'input', placeholder: 'qwen3:0.6b', 'aria-label': 'Ollama model tag', maxlength: 128 });
      const download = h('details', { class: 'pa-download' }, h('summary', {}, 'Download an Ollama model'),
        hint('Ollama downloads the model to this computer. Check its license and disk requirements first.'),
        row(tag, action('Download', async () => {
          const pick = tag.value.trim(), localPort = Number(port.value);
          if (!pick || !(await confirmDialog({ title: 'Download ' + pick + '?', body: 'This needs internet access and can use several GB. Ollama keeps the model if you close this form.', confirm: 'Download' }))) return;
          result.textContent = 'Downloading ' + pick + ' in Ollama...';
          try {
            await call('download', { name: pick, port: localPort, confirm: true });
            if (provider.value === 'ollama' && Number(port.value) === localPort) await detect(pick);
          } catch (e) { result.textContent = e.message; }
        }, { iconName: 'download' })));
      const update = () => {
        generation++;
        const llama = provider.value === 'llama';
        help.textContent = llama ? 'Start llama-server locally with a loaded model.' : 'Start Ollama on this computer to chat or download a model.';
        download.hidden = llama;
        result.textContent = '';
        setChoices([]);
      };
      provider.onchange = () => { port.value = provider.value === 'llama' ? 8080 : 11434; update(); };
      port.oninput = update;
      update();
      if (current?.model) { setChoices([current.model], current.model.name); mode.value = current.auto ? 'auto' : 'manual'; }
      const save = action(creating ? 'Create agent' : 'Save changes', async () => {
        const chosen = model.value ? models[Number(model.value)] : null;
        if (!name.value.trim()) { name.focus(); return; }
        const r = await call('configure', { agent: current?.agent_name || '', name: name.value.trim(),
          instructions: instructions.value, provider: provider.value, auto: mode.value === 'auto',
          model: chosen && { name: chosen.name, digest: chosen.digest, port: Number(port.value), ...options.values() } });
        d.close();
        onSaved(r.agent);
      }, { kind: 'primary', iconName: 'check' });
      box.append(dialogHead(creating ? 'Create a personal agent' : 'Agent settings',
        creating ? 'Only you have access until you share it.' : 'Saving turns off any direct chat replies using this agent.', d),
        h('div', { class: 'pa-grid' },
          h('div', { class: 'pa-pair' }, field('Name', name), creating ? field('Starting point', preset) : null),
          field('Instructions for the model', instructions),
          hint('Only you can edit instructions. Keep secrets out of instructions and shared notes.'),
          h('section', { class: 'pa-well' },
            h('div', { class: 'pa-runtime' }, field('Local service', provider), field('Port', port),
              action('Find models', () => detect(), { iconName: 'search' })),
            help, field('Model', model), result, options.node, download),
          field('Questions from devices', mode),
          hint('AI uses recent messages in this thread and text from notes, events and reminders. It cannot open attached files.')),
        h('div', { class: 'dialog-foot' }, button('Cancel', { onclick: () => d.close() }), save));
    }, { label: current ? 'Agent settings' : 'Create a personal agent', wide: true });
  }

  function shelf(peers, changed) {
    const list = h('div', { class: 'pa-cards' });
    const heading = h('h2', { class: 'source-title' }, icon('agent'), 'On this computer');
    const open = (agent, peer = '') => workspace(agent, peer, changed);
    const make = button('Create agent', { kind: 'primary', iconName: 'plus', onclick: () => configure(null, (id) => open(id)) });
    const box = h('section', { class: 'pa-shelf' }, h('div', { class: 'pa-split' }, heading, make), list);
    function card(a, peer) {
      const name = String(a.display_name || 'Personal agent');
      const source = peer ? deviceName(peer) + ' / ' + (accessNames[a.access_mode] || 'Shared') :
        (a.model || 'Personal replies') + ' / ' + (a.shared ? plural(a.shared, 'device') : 'Only me');
      return h('button', { class: 'pa-tile', type: 'button', onclick: () => open(a.agent_name, peer) },
        avatar(name, a.agent_name), h('span', { class: 'grow' }, h('strong', { text: name }), h('small', { text: source })),
        a.waiting ? h('span', { class: 'chip signal', text: a.waiting + ' to answer' }) : icon('open', 'icon sm'));
    }
    call('list').then(({ agents = [] }) => {
      list.replaceChildren(...agents.map((a) => card(a, '')));
      if (!agents.length) list.append(h('div', { class: 'pa-intro' },
        h('div', {}, h('strong', {}, 'Start with a notebook or a local model.'),
          hint('Collect files and notes, chat privately, then let a friend ask you or your model.'))));
    }).catch((e) => list.replaceChildren(hint(e.message)));
    const others = peers.filter((p) => connections().some((c) => c.id === p.peer_id && c.status === 'online'))
      .flatMap((p) => (p.advertised_agents || []).filter(isShared).map((a) => card(a, p.peer_id)));
    if (others.length) box.append(h('h2', { class: 'source-title' }, icon('devices'), 'Shared with me'), h('div', { class: 'pa-cards' }, others));
    return box;
  }

  function workspace(agent, peer, changed) {
    const owner = !peer;
    let thread = '', data, sending = false, transfer = false, generation = 0;
    const ask = (op, args = {}) => call(op, { agent, peer, ...args });
    dialog((box, d) => {
      box.classList.add('pa-space');
      const head = h('header', { class: 'pa-split' });
      const chat = h('section', { class: 'pa-chat', 'aria-label': 'Agent chat' });
      const library = h('section', { class: 'pa-library', 'aria-label': 'Shared content' });
      const tab = h('div', { class: 'segmented pa-tabs' });
      function switchView(files) {
        box.classList.toggle('show-content', files);
        tab.children[0].setAttribute('aria-pressed', String(!files));
        tab.children[1].setAttribute('aria-pressed', String(files));
      }
      tab.append(h('button', { type: 'button', onclick: () => switchView(false) }, 'Chat'),
        h('button', { type: 'button', onclick: () => switchView(true) }, 'Content'));
      switchView(false);
      const log = h('div', { class: 'pa-log', role: 'log', 'aria-label': 'Messages' });
      const input = h('textarea', { class: 'input', rows: 2, maxlength: 4000, 'aria-label': 'Agent message' });
      const status = h('span', { class: 'pa-status', role: 'status' });
      const send = action('Send', async () => {
        const message = input.value.trim();
        if (!message || sending) { input.focus(); return; }
        sending = true;
        input.readOnly = true;
        const personal = owner && thread;
        status.textContent = personal || (peer && !data.auto) ? 'Sending...' : 'Waiting for the local model...';
        const draft = h('article', { class: 'pa-bubble', 'aria-live': 'off' });
        const question = h('article', { class: 'pa-bubble mine', text: message });
        const start = log.querySelector('.pa-start');
        const preview = (text) => {
          if (!box.isConnected) return;
          const follow = !draft.isConnected || log.scrollTop + log.clientHeight >= log.scrollHeight - 42;
          if (!draft.isConnected) {
            start?.remove();
            log.append(question, draft);
            status.textContent = 'Generating…';
          }
          draft.textContent = text;
          if (follow) log.scrollTop = log.scrollHeight;
        };
        try {
          if (personal) await ask('reply', { thread, message });
          else await streamed('personal-agent', { op: 'ask', agent, peer, thread, message }, preview);
          input.value = '';
          await update(true);
        } finally {
          draft.remove();
          question.remove();
          if (start && !log.childElementCount) log.append(start);
          sending = false;
          input.readOnly = false;
          status.textContent = '';
          input.focus();
        }
      }, { kind: 'primary', iconName: 'send' });
      input.onkeydown = (ev) => {
        if (ev.key === 'Enter' && !ev.shiftKey && !ev.isComposing) { ev.preventDefault(); send.click(); }
      };
      const channel = h('div', { class: 'pa-channel' });
      const foot = h('div', { class: 'pa-compose' }, status, row(input, send));
      chat.append(channel, log, foot);
      const transferStatus = h('p', { role: 'status', class: 'pa-status' });
      const content = h('div', { class: 'pa-items' });
      const tools = h('div', { class: 'pa-split' });
      library.append(tools, transferStatus, content);
      box.append(head, tab, h('div', { class: 'pa-columns' }, chat, library));
      const settings = () => configure(data, () => update(true));
      const close = button('', { kind: 'ghost', title: 'Close agent', iconName: 'x', onclick: () => d.close() });
      const drafts = new Map();
      const editAccess = () => accessDialog(data, ask, update);
      function draw() {
        const writable = owner || data.access_mode === 'edit' || data.access_mode === 'admin';
        const admin = owner || data.access_mode === 'admin';
        const name = String(data.display_name || 'Personal agent');
        const grants = Object.keys(data.grants || {});
        const sub = owner ? (data.model?.name || 'No model') + ' / ' + (grants.length ? plural(grants.length, 'device') + (data.auto ? ' / AI replies' : ' / Manual replies') : 'Only me') :
          deviceName(peer) + ' / ' + (accessNames[data.access_mode] || 'Shared');
        head.replaceChildren(h('div', { class: 'pa-identity' }, avatar(name, agent),
          h('div', { class: 'grow' }, h('h2', { text: name }), hint(sub))),
          row(owner ? button('Share', { iconName: 'share', size: 'sm', onclick: editAccess }) : null,
            owner ? button('', { kind: 'ghost', title: 'Agent settings', iconName: 'settings', onclick: settings }) : null,
            button('', { kind: 'ghost', iconName: 'refresh', title: 'Refresh agent', onclick: () => update(true) }),
            owner ? action('', async () => {
              if (!await confirmDialog({ title: 'Delete ' + name + '?', body: 'This deletes its chats and attached copies and ends access for everyone. Original files stay on your computer.', confirm: 'Delete agent', danger: true })) return;
              await ask('remove'); d.close();
            }, { size: 'sm', kind: 'ghost', iconName: 'trash', title: 'Delete agent' }) : null, close));
        const personal = owner && thread;
        const disabled = owner && (personal ? !grants.includes(thread) : !data.model);
        const mode = personal ? 'Reply as yourself' : owner ? 'Private chat' : data.auto ? 'AI replies' : 'Personal replies';
        channel.replaceChildren();
        if (owner && (data.threads.length || thread)) {
          const threads = select('Conversation', [['', 'Private chat'], ...data.threads.map((t) =>
            [t.id, deviceName(t.id) + (t.waiting ? ' (waiting)' : '')])], thread);
          threads.onchange = () => {
            if (sending) { threads.value = thread; return; }
            drafts.set(thread, input.value);
            thread = threads.value;
            input.value = drafts.get(thread) || '';
            foot.hidden = true; log.replaceChildren();
            update(true);
          };
          channel.append(threads);
        } else channel.append(h('strong', {}, mode));
        if (owner && data.messages.length) channel.append(action('Clear', async () => {
          if (!await confirmDialog({ title: 'Clear this conversation?', body: 'The messages in this thread will be removed from the agent.', confirm: 'Clear messages', danger: true })) return;
          await ask('clear', { thread }); thread = ''; input.value = ''; await update(true);
        }, { kind: 'ghost', size: 'sm' }));
        const nearEnd = log.scrollTop + log.clientHeight >= log.scrollHeight - 42;
        log.replaceChildren();
        if (!data.messages.length) {
          log.append(h('div', { class: 'pa-start' }, icon('chat'),
            h('h3', {}, owner ? data.model ? 'Ask about your notes' : 'Ready when you are' : data.auto ? 'Ask ' + name : 'Ask the owner'),
            hint(owner ? data.model ? 'Only you see this chat. Add notes for your model to use.' :
              'Add notes and files now. Connect a model for private chat, or share and answer questions yourself.' :
              data.auto ? 'A model on the other computer will answer. Its owner can see this thread.' : 'The owner will respond here when available.'),
            owner && !data.model ? button('Choose a model', { iconName: 'bolt', onclick: settings }) : null));
        }
        for (const m of data.messages) {
          const mine = personal ? m.role === 'assistant' && !m.ai : m.role === 'user';
          const label = m.ai ? name + ' / AI' : mine ? 'You' : personal ? deviceName(thread) : deviceName(peer);
          log.append(h('article', { class: 'pa-bubble' + (mine ? ' mine' : '') },
            h('header', { class: 'pa-split' }, h('strong', { text: label }), AutoYouRich.actions(m.content)),
            AutoYouRich.render(m.content)));
        }
        if (personal && disabled) log.append(hint('This device no longer has access.'));
        if (peer && data.messages.at(-1)?.role === 'user') log.append(hint('Waiting for a personal reply.'));
        if (nearEnd || sending) log.scrollTop = log.scrollHeight;
        input.placeholder = personal ? 'Reply to ' + deviceName(thread) : peer && !data.auto ? 'Ask the owner' : 'Message ' + name;
        foot.hidden = !!disabled;
        tools.replaceChildren(h('h3', {}, 'Content', h('small', { text: String(data.items.length) })),
          writable ? button('Add', { size: 'sm', iconName: 'plus', onclick: () => addContent(ask, update, runTransfer) }) : hint('View only'));
        const expanded = new Set([...content.querySelectorAll('details[open]')].map((el) => el.dataset.folder));
        content.replaceChildren();
        if (!data.items.length) content.append(h('div', { class: 'pa-empty' }, icon('folder'),
          hint(writable ? 'Add notes, dates, voice clips, files or a folder. Everyone with access can see this collection.' : 'No shared items yet.')));
        const folders = new Map([['', content]]);
        for (const item of data.items) {
          const path = item.kind === 'file' ? item.title.split('/') : [item.title];
          const name = path.pop();
          let parent = '', dest = content;
          for (const segment of path) {
            parent += '/' + segment;
            if (!folders.has(parent)) {
              const dir = h('details', { 'data-folder': parent, open: expanded.has(parent) },
                h('summary', {}, icon('folder', 'icon sm'), segment));
              dest.append(dir);
              folders.set(parent, dir);
            }
            dest = folders.get(parent);
          }
          const meta = item.kind === 'file' ? formatBytes(item.size) : item.kind === 'note' ? 'Note' :
            (item.kind === 'event' ? 'Event' : 'Reminder') + ' / ' + item.date.replace('T', ' ');
          dest.append(h('button', { type: 'button', class: 'pa-item', onclick: () =>
            showItem(item, ask, writable, admin, update, runTransfer).catch(warn) },
            icon(fileIcon(item), 'icon sm'), h('span', {}, h('strong', { text: name }), h('small', { text: meta }))));
        }
      }
      async function runTransfer(work) {
        if (transfer) throw Error('Finish the current transfer first.');
        transfer = true;
        switchView(true);
        try {
          await work((s) => {
            if (!box.isConnected) throw Error('Transfer stopped.');
            transferStatus.textContent = s;
          });
        } finally {
          transferStatus.textContent = '';
          transfer = false;
          await update(true);
        }
      }
      async function update(force = false) {
        const n = ++generation;
        try {
          const result = await ask('open', { thread, known: force ? '' : data?.tag });
          if (!box.isConnected || n !== generation || result.unchanged) return;
          data = result; draw();
          if (force && !sending) log.scrollTop = log.scrollHeight;
        } catch (e) {
          if (box.isConnected && n === generation) { d.close(); warn(e); }
        }
      }
      // Keep the draft and scroll position independent of device state updates.
      let timer;
      async function tick() {
        if (!sending && !transfer && !document.hidden && (peer || Object.keys(data?.grants || {}).length)) await update();
        if (box.isConnected) timer = setTimeout(tick, peer ? 4200 : 3000);
      }
      d.onclose = () => { clearTimeout(timer); changed(); };
      update(true).then(() => { if (box.isConnected) timer = setTimeout(tick, 3000); });
    }, { label: 'Personal agent workspace', wide: true });
  }

  function accessDialog(data, ask, update) {
    dialog((box, d) => {
      const live = connections().filter((c) => c.status === 'online' && /^[a-f0-9]{64}$/.test(c.id));
      const devices = [...new Set([...Object.keys(data.grants), ...live.map((c) => c.id)])];
      const list = h('div', { class: 'pa-grid' });
      box.append(dialogHead('Share ' + data.display_name, 'Each device gets its own conversation and the same collection of content.', d),
        h('div', { class: 'pa-well' }, h('strong', {}, 'View includes questions and downloads.'),
          hint('Edit adds writing and uploading. Admin also allows deleting content. Only you control instructions, models and access.')), list);
      if (!devices.length) list.append(hint('Connect a device first, then open Share. Give it Personal Agents permission in Devices.'));
      for (const device of devices) {
        const label = deviceName(device), online = live.some((c) => c.id === device);
        const pick = select('Access for ' + label, Object.entries(accessNames), data.grants[device] || 'none');
        if (!online) for (const opt of pick.options) opt.disabled = opt.value !== 'none' && !opt.selected;
        let previous = pick.value;
        pick.onchange = async () => {
          const access = pick.value;
          pick.disabled = true;
          try {
            if (access !== 'none' && !await confirmDialog({ title: 'Allow ' + label + ' to use ' + data.display_name + '?',
              body: accessNames[access] + ' covers all current and future items. Downloads can be kept. ' +
                (data.auto ? 'The model will reply automatically.' : 'You can answer questions yourself.'), confirm: 'Allow access' })) {
              pick.value = previous; return;
            }
            await ask('grant', { device, access });
            previous = access;
            await update(true); refresh();
            toast(access === 'none' ? 'Access removed.' : 'Access updated.');
          } catch (e) { pick.value = previous; warn(e); } finally { pick.disabled = false; }
        };
        list.append(h('div', { class: 'pa-device' }, avatar(label, device),
          h('div', { class: 'grow' }, h('strong', { text: label }), h('small', { text: device.slice(0, 12) + (online ? '' : ' / Offline') })), pick));
      }
      box.append(h('div', { class: 'dialog-foot' }, button('Done', { kind: 'primary', onclick: () => d.close() })));
    }, { label: 'Share agent' });
  }

  function fileIcon(item) {
    if (item.kind !== 'file') return item.kind === 'note' ? 'file' : 'check';
    return ({ image: 'image', video: 'video', audio: 'wave' })[mediaType(item.title).split('/')[0]] || 'file';
  }
  function mediaType(title) {
    const ext = title.split('.').pop().toLowerCase();
    const types = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', webp: 'image/webp', gif: 'image/gif',
      wav: 'audio/wav', mp3: 'audio/mpeg', m4a: 'audio/mp4', ogg: 'audio/ogg', weba: 'audio/webm',
      mp4: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime' };
    return Object.hasOwn(types, ext) ? types[ext] : 'application/octet-stream';
  }
  function saveBlob(blob, title) {
    const url = URL.createObjectURL(blob);
    const a = h('a', { href: url, download: title.split('/').pop().replace(/[<>:"\\|?*\x00-\x1f]/g, '_') || 'attachment' });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  }
  // A floating local time avoids silently changing an invitation to UTC.
  function exportDate(item) {
    const escape = (s) => s.replace(/\\/g, '\\\\').replace(/\r\n|\n|\r/g, '\\n').replace(/[,;]/g, '\\$&');
    const due = item.date.replace(/[-:]/g, '') + '00';
    const stamp = new Date().toISOString().replace(/[-:]/g, '').split('.')[0] + 'Z';
    const reminder = item.kind === 'reminder';
    const kind = reminder ? 'VTODO' : 'VEVENT';
    const lines = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//AutoYou Connect//Personal Agents//EN',
      'BEGIN:' + kind, 'UID:' + item.id + '@connect.invalid', 'DTSTAMP:' + stamp, (reminder ? 'DUE:' : 'DTSTART:') + due,
      'SUMMARY:' + escape(item.title), 'DESCRIPTION:' + escape(item.text)];
    if (reminder) lines.push('BEGIN:VALARM', 'TRIGGER;RELATED=END:PT0S', 'ACTION:DISPLAY', 'DESCRIPTION:' + escape(item.title), 'END:VALARM');
    lines.push('END:' + kind, 'END:VCALENDAR', '');
    saveBlob(new Blob([lines.join('\r\n')], { type: 'text/calendar;charset=utf-8' }), item.title + '.ics');
  }
  async function upload(ask, file, progress) {
    const title = file.webkitRelativePath || file.name;
    progress('Adding ' + title);
    const { upload, chunk } = await ask('begin', { title, size: file.size });
    let offset = 0;
    try {
      if (typeof upload !== 'string' || !Number.isInteger(chunk) || chunk <= 0 || chunk > 98304) throw Error('Unsupported transfer size.');
      do {
        progress(title + ' / ' + formatBytes(offset) + ' of ' + formatBytes(file.size));
        const bytes = new Uint8Array(await file.slice(offset, offset + chunk).arrayBuffer());
        let raw = '';
        for (let i = 0; i < bytes.length; i += 8192) raw += String.fromCharCode(...bytes.subarray(i, i + 8192));
        const next = await ask('chunk', { upload, offset, data: btoa(raw) });
        offset += bytes.length;
        if (offset !== next.offset || (offset === file.size && !next.done)) throw Error('Transfer interrupted.');
      } while (offset < file.size);
    } catch (e) {
      await ask('cancel', { upload }).catch(() => {});
      throw e;
    }
  }
  async function readFile(ask, item, progress) {
    const parts = [];
    let offset = 0;
    if (!Number.isSafeInteger(item.size) || item.size < 0 || item.size > 268435456) throw Error('Unsupported file size.');
    while (offset < item.size) {
      progress('Reading ' + formatBytes(offset) + ' of ' + formatBytes(item.size));
      const r = await ask('read', { id: item.id, offset });
      if (r.size !== item.size || typeof r.data !== 'string' || !r.data.length || r.data.length > 131072) throw Error('File changed. Try again.');
      const raw = atob(r.data);
      if (!raw || offset + raw.length > item.size) throw Error('Invalid file data.');
      parts.push(Uint8Array.from(raw, (ch) => ch.charCodeAt(0)));
      offset += raw.length;
    }
    return new Blob(parts, { type: mediaType(item.title) });
  }
  function recordVoice(add) {
    dialog((box, d) => {
      let recorder, stream, timeout;
      const parts = [];
      const status = hint('Up to five minutes. You can also add an existing recording as a file.');
      const stop = () => { clearTimeout(timeout); stream?.getTracks().forEach((t) => t.stop()); };
      const start = action('Start recording', async () => {
        if (!navigator.mediaDevices?.getUserMedia || !window.MediaRecorder) throw Error('Use your recorder and attach the file here.');
        try {
          stream = await navigator.mediaDevices.getUserMedia({ audio: true });
          if (!box.isConnected) { stop(); return; }
          recorder = new MediaRecorder(stream);
          recorder.ondataavailable = (ev) => { if (ev.data.size) parts.push(ev.data); };
          recorder.onstop = () => {
            stop();
            if (!box.isConnected || !parts.length) return;
            const mime = recorder.mimeType || parts[0].type;
            const ext = mime.includes('mp4') ? 'm4a' : mime.includes('ogg') ? 'ogg' : 'weba';
            const file = new File(parts, 'Voice-' + Date.now() + '.' + ext, { type: mime });
            d.close(); add([file]).catch(warn);
          };
          recorder.start();
          status.textContent = 'Recording...';
          start.replaceWith(action('Stop and add', () => recorder.stop(), { kind: 'primary' }));
          timeout = setTimeout(() => { if (recorder.state === 'recording') recorder.stop(); }, 300000);
        } catch (e) { stop(); throw e; }
      }, { iconName: 'mic', kind: 'primary' });
      d.onclose = stop;
      box.append(dialogHead('Record voice', 'Anyone with access will be able to play this recording.', d), status,
        h('div', { class: 'dialog-foot' }, button('Cancel', { onclick: () => d.close() }), start));
    }, { label: 'Record voice' });
  }
  function addContent(ask, update, transfer) {
    dialog((box, d) => {
      const add = (files) => transfer(async (progress) => {
        for (const file of files) await upload(ask, file, progress);
      });
      function picker(folder) {
        const input = h('input', { type: 'file', multiple: true, hidden: true, webkitdirectory: folder, 'aria-label': folder ? 'Select folder' : 'Select files' });
        input.onchange = async () => {
          const files = Array.from(input.files);
          if (!files.length) return;
          if (files.length > 256 || files.some((f) => f.size > 268435456)) { warn(Error('Choose up to 256 files of up to 256 MiB each.')); return; }
          if (folder && !await confirmDialog({ title: 'Copy ' + plural(files.length, 'file') + '?',
            body: 'Everyone with access can download these copies, including files in subfolders. Check the folder for private data first.', confirm: 'Add folder' })) return;
          d.close();
          add(files).catch(warn);
        };
        return h('div', {}, input, button(folder ? 'Folder' : 'Files and media', { iconName: folder ? 'folder' : 'paperclip', onclick: () => input.click() }));
      }
      box.append(dialogHead('Add content', 'New items are visible to everyone with access to this agent.', d),
        h('div', { class: 'pa-pickers' },
          ['Note', 'Event', 'Reminder'].map((title) => button(title, { iconName: title === 'Note' ? 'file' : 'check', onclick: () => {
            d.close(); textItem({ kind: title.toLowerCase() }, ask, true, false, update);
          } })),
          picker(false), picker(true), button('Voice recording', { iconName: 'mic', onclick: () => { d.close(); recordVoice(add); } })),
        hint('Files, images, videos and games are copied here. Changes to the originals stay on your computer.'));
    }, { label: 'Add content' });
  }
  function deleteItem(item, ask, d, update) {
    return action('Delete', async () => {
      if (!await confirmDialog({ title: 'Delete this item?', body: 'It will disappear for everyone. Downloaded copies stay on their devices.', confirm: 'Delete item', danger: true })) return;
      await ask('delete', { id: item.id }); d.close(); await update(true);
    }, { kind: 'danger' });
  }
  function textItem(item, ask, edit, admin, update) {
    dialog((box, d) => {
      const title = h('input', { class: 'input', maxlength: 160, readonly: !edit, value: item.title || '' });
      const text = h('textarea', { class: 'input', rows: 7, maxlength: 12000, readonly: !edit });
      text.value = item.text || '';
      const date = h('input', { class: 'input', type: 'datetime-local', readonly: !edit, value: item.date });
      const scheduled = item.kind !== 'note';
      box.append(dialogHead((item.id ? '' : 'New ') + item.kind, scheduled ? 'Local time. Import the calendar file to use alerts in your calendar app.' : null, d),
        h('div', { class: 'pa-grid' }, field('Title', title), scheduled ? field('Date and time', date) : null, field('Details', text)),
        h('div', { class: 'dialog-foot' }, admin && item.id ? deleteItem(item, ask, d, update) : null,
          item.id && scheduled ? button('Calendar file', { iconName: 'download', onclick: () => exportDate(item) }) : null,
          edit ? action('Save', async () => {
            if (scheduled && (!date.value || !date.checkValidity())) { date.focus(); return; }
            await ask('put', { id: item.id, kind: item.kind, title: title.value, text: text.value, date: date.value });
            d.close(); await update(true);
          }, { kind: 'primary' }) : null));
    }, { label: 'Agent ' + item.kind });
  }
  async function showItem(item, ask, edit, admin, update, transfer) {
    if (item.kind !== 'file') {
      const entry = await ask('get', { id: item.id });
      textItem(entry, ask, edit, admin, update);
      return;
    }
    dialog((box, d) => {
      let url;
      const title = h('input', { class: 'input', value: item.title, maxlength: 256, readonly: !edit });
      const mime = mediaType(item.title);
      const preview = h('div', { class: 'pa-preview' });
      const status = h('p', { role: 'status' });
      const load = (show) => transfer(async () => {
        try {
          const blob = await readFile(ask, item, (s) => {
            if (!box.isConnected) throw Error('Transfer stopped.');
            status.textContent = s;
          });
          if (!box.isConnected) return;
          if (!show) return saveBlob(blob, item.title);
          if (url) URL.revokeObjectURL(url);
          url = URL.createObjectURL(blob);
          const type = mime.split('/')[0];
          preview.replaceChildren(h(type === 'image' ? 'img' : type, { controls: true, alt: item.title, src: url, onerror: () => preview.replaceChildren(hint('Preview unavailable. Download to open the file.')) }));
        } finally { status.textContent = ''; }
      });
      d.onclose = () => { if (url) URL.revokeObjectURL(url); };
      box.append(dialogHead('File', formatBytes(item.size), d), field('File name', title), preview, status,
        h('div', { class: 'dialog-foot' }, admin ? deleteItem(item, ask, d, update) : null,
          edit ? action('Rename', async () => { await ask('rename', { id: item.id, title: title.value }); d.close(); await update(true); }) : null,
          mime !== 'application/octet-stream' ? action('Preview', () => load(true)) : null,
          action('Download', () => load(false), { iconName: 'download', kind: 'primary' })));
    }, { label: 'Agent file' });
  }

  function chatControl(c) {
    const conversation = c.id;
    const read = () => call('responder', { conversation });
    const btn = action('Replies', async () => {
      const [state, { agents }] = await Promise.all([read(), call('list')]);
      const choices = (agents || []).filter((a) => a.model);
      dialog((box, d) => {
        const pick = select('Reply in this chat', [['', 'I will reply'], ...choices.map((a) => [a.agent_name, a.display_name + ' / ' + a.model])], state.agent);
        box.append(dialogHead('Replies to ' + c.name, 'This choice ends when the connection closes.', d),
          field('Reply in this chat', pick),
          h('div', { class: 'pa-well' }, hint('The model can reply to incoming text using its instructions and notes. Choose an agent only if this person may learn what is in those notes. Files and private chats stay separate.')),
          h('div', { class: 'dialog-foot' }, choices.length ? null :
            button('Set up an agent', { iconName: 'agent', onclick: () => { d.close(); go('/agents'); } }),
            action('Apply', async () => {
              await call('respond-as', { conversation, agent: pick.value });
              d.close(); sync(); refresh();
            }, { kind: 'primary' })));
      }, { label: 'Chat replies' });
    }, { size: 'sm', iconName: 'agent', kind: 'ghost' });
    // Reserve the space immediately. Changing the composer height after
    // messages render moves the latest message out of view on small screens.
    btn.disabled = true;
    async function sync() {
      try {
        const { agent } = await read();
        btn.classList.toggle('primary', !!agent);
        btn.classList.toggle('ghost', !agent);
        btn.replaceChildren(icon('agent', 'icon sm'), agent ? 'AI replies on' : 'Replies');
        btn.title = 'Choose manual or automatic replies';
        btn.disabled = false;
      } catch { btn.hidden = true; }
    }
    sync();
    return btn;
  }
  return { shelf, chatControl, isShared };
};
