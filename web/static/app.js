// Felix — page behaviour. Plain DOM, no dependencies.
// Everything that comes from a scan (agent text, tool output, file names) is untrusted and is
// only ever inserted with textContent.
'use strict';

const $ = id => document.getElementById(id);
function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}
const dur = s => { s = Math.max(0, Math.floor(s)); return s >= 60 ? Math.floor(s / 60) + 'm ' + String(s % 60).padStart(2, '0') + 's' : s + 's'; };
const clock = t => { const s = Math.floor(t); return String(Math.floor(s / 60)).padStart(2, '0') + ':' + String(s % 60).padStart(2, '0'); };

// Any form with data-confirm asks first.
document.addEventListener('submit', e => {
  const msg = e.target.dataset && e.target.dataset.confirm;
  if (msg && !confirm(msg)) e.preventDefault();
});

// Dialogs open from [data-open=id] and close from [data-close]; search boxes filter the table they name.
document.addEventListener('click', e => {
  const open = e.target.closest('[data-open]'), close = e.target.closest('[data-close]');
  if (open) $(open.dataset.open).showModal();
  if (close) close.closest('dialog').close();
});
document.addEventListener('input', e => {
  const id = e.target.dataset && e.target.dataset.filter;
  if (!id) return;
  const text = e.target.value.trim().toLowerCase();
  $(id).querySelectorAll('tbody tr').forEach(r => { r.hidden = !r.textContent.toLowerCase().includes(text); });
});

// ---------------------------------------------------------------- new scan dialog + live scan list
const form = $('upload');
if (form) {
  const inp = $('apk'), drop = $('drop'), info = $('fileinfo'), nameEl = $('name'), msg = $('upmsg'), prog = $('prog'), go = $('go');

  function picked() {
    const f = inp.files[0];
    if (!f) return;
    if (!/\.apk$/i.test(f.name)) { msg.textContent = 'Please choose a .apk file.'; inp.value = ''; info.textContent = ''; return; }
    info.textContent = f.name + ' · ' + (f.size / 1048576).toFixed(1) + ' MB';
    msg.textContent = '';
    if (!nameEl.value) nameEl.value = f.name.replace(/\.apk$/i, '').replace(/[^\w-]/g, '').slice(0, 40);
  }
  inp.addEventListener('change', picked);
  ['dragenter', 'dragover'].forEach(n => drop.addEventListener(n, e => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach(n => drop.addEventListener(n, e => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', e => { if (e.dataTransfer.files.length) { inp.files = e.dataTransfer.files; picked(); } });

  form.addEventListener('submit', e => {
    e.preventDefault();
    if (!inp.files[0]) { msg.textContent = 'Choose an APK first.'; return; }
    const fail = text => { msg.textContent = text; prog.hidden = true; go.disabled = false; };
    const x = new XMLHttpRequest();
    x.open('POST', form.action);
    x.upload.onprogress = ev => { if (ev.lengthComputable) { prog.hidden = false; prog.value = 100 * ev.loaded / ev.total; } };
    x.onload = () => {
      if (x.status < 400) { location.href = x.responseURL; return; }  // the server redirected us to the new scan
      let detail = 'Upload failed.';
      try { detail = JSON.parse(x.responseText).detail || detail; } catch (_) { /* not JSON */ }
      fail(detail);
    };
    x.onerror = () => fail('Upload failed. Is the server still running?');
    go.disabled = true;
    msg.textContent = 'Uploading…';
    x.send(new FormData(form));
  });
}

const scans = $('scans');
if (scans) {
  // While a scan is running, refresh just the table (re-rendered by the server) so an open dialog keeps its state.
  setInterval(() => {
    if (!scans.querySelector('[data-live]')) return;
    fetch(location.pathname).then(r => r.text()).then(t => {
      const fresh = new DOMParser().parseFromString(t, 'text/html').getElementById('scans');
      if (fresh) scans.innerHTML = fresh.innerHTML;
    }).catch(() => {});
  }, 4000);
}

// ---------------------------------------------------------------- scan page: tabs
const tabs = [...document.querySelectorAll('[role=tab]')];
function showTab(name) {
  tabs.forEach(t => t.setAttribute('aria-selected', t.dataset.tab === name));
  document.querySelectorAll('[data-panel]').forEach(p => { p.hidden = p.dataset.panel !== name; });
}
function fromHash() {
  const hash = location.hash.slice(1);
  const target = hash && document.getElementById(hash);
  const start = tabs.find(t => t.dataset.tab === hash) || tabs.find(t => 'default' in t.dataset) || tabs[0];
  showTab(start.dataset.tab);
  if (target && target.classList.contains('finding')) {  // deep link to one finding
    showTab('findings'); target.open = true; target.scrollIntoView();
  }
}
if (tabs.length) {
  fromHash();
  addEventListener('hashchange', fromHash);
  tabs.forEach(t => t.addEventListener('click', () => { showTab(t.dataset.tab); history.replaceState(null, '', '#' + t.dataset.tab); }));
}

// ---------------------------------------------------------------- scan page: report filters
const list = $('findings');
if (list) {
  const cards = [...list.querySelectorAll('.finding')];
  const SEV = ['Critical', 'High', 'Medium', 'Low', 'Info'];
  const q = $('q'), groupby = $('groupby'), chips = [...document.querySelectorAll('.chips .chip')];  // not the ask buttons, which share the look
  let sev = 'all';

  function apply() {
    const text = q.value.trim().toLowerCase(), by = groupby.value;
    const groups = [...new Set(cards.map(c => c.dataset[by]))]
      .sort((a, b) => by === 'sev' ? SEV.indexOf(a) - SEV.indexOf(b) : a.localeCompare(b));
    list.textContent = '';
    let shown = 0;
    for (const g of groups) {
      const vis = cards.filter(c => c.dataset[by] === g && (sev === 'all' || c.dataset.sev === sev)
        && (!text || c.textContent.toLowerCase().includes(text)));
      if (!vis.length) continue;
      list.append(el('h3', '', g + ' (' + vis.length + ')'), ...vis);
      shown += vis.length;
    }
    $('nofind').hidden = shown > 0;
  }
  chips.forEach(c => c.addEventListener('click', () => {
    sev = c.dataset.sev;
    chips.forEach(o => o.classList.toggle('on', o === c));
    apply();
  }));
  q.addEventListener('input', apply);
  groupby.addEventListener('change', apply);
  $('expand').addEventListener('click', e => {
    const open = e.target.textContent === 'Expand all';
    cards.forEach(c => { c.open = open; });
    e.target.textContent = open ? 'Collapse all' : 'Expand all';
  });
  list.addEventListener('click', e => {
    if (!e.target.classList.contains('copy')) return;
    navigator.clipboard.writeText(e.target.nextElementSibling.textContent)
      .then(() => { e.target.textContent = 'Copied'; setTimeout(() => { e.target.textContent = 'Copy'; }, 1200); });
  });
  apply();
}

// ---------------------------------------------------------------- ask the analyst about one finding
function ask(box, question) {
  const inp = box.querySelector('input'), out = box.querySelector('.answer'), btns = box.querySelectorAll('button');
  if (!question) { inp.focus(); return; }
  const fd = new FormData();
  fd.append('finding', box.closest('.finding').id);
  fd.append('question', question);
  btns.forEach(b => { b.disabled = true; });
  out.hidden = false;
  out.textContent = 'The analyst is reading the code…';
  fetch('/scan/' + document.body.dataset.scan + '/ask', { method: 'POST', body: fd })
    .then(r => r.json().then(j => r.ok ? j.answer : Promise.reject(j.detail)))
    .then(text => { out.textContent = text; })   // model output: text only, never HTML
    .catch(err => { out.textContent = typeof err === 'string' ? err : 'Could not get an answer. Try again.'; })
    .finally(() => btns.forEach(b => { b.disabled = false; }));
}
document.addEventListener('click', e => {
  const b = e.target.closest('.ask [data-q], .ask [data-send]');
  if (b) ask(b.closest('.ask'), b.dataset.q || b.closest('.ask').querySelector('input').value.trim());
});
document.addEventListener('keydown', e => {
  if (e.key === 'Enter' && e.target.closest('.askrow')) ask(e.target.closest('.ask'), e.target.value.trim());
});

// ---------------------------------------------------------------- printable report
const printBtn = $('print');
if (printBtn) printBtn.addEventListener('click', () => window.print());
addEventListener('beforeprint', () => document.querySelectorAll('details').forEach(d => { d.open = true; }));

// ---------------------------------------------------------------- scan page: live activity
const feed = $('feed');
if (feed) {
  const body = document.body, live = ['queued', 'running'].includes(body.dataset.status);
  const ICON = { info: '', status: '✓', text: '', tool: '›', log: '', error: '✕', thinking: '✻', output: '↳' };
  const VERB = { Read: 'Reviewed', Write: 'Wrote', Grep: 'Searched for', Glob: 'Listed', Bash: 'Ran a verification check' };
  const ORDER = ['decompile', 'baseline', 'agent', 'done'];
  const steps = {}, started = {}, files = new Set();
  document.querySelectorAll('.step').forEach(s => { steps[s.dataset.phase] = s; });
  let tools = 0, lastT = 0;

  function row(e) {
    if (e.kind === 'stage') {               // a methodology stage divider, full width
      const r = el('div', 'ev stage');
      r.append(el('span', 't', clock(e.t)), el('b', '', e.text || ''));
      return r;
    }
    const r = el('div', 'ev ' + e.kind), d = el('span', 'd');
    const ico = el('span', 'ico', ICON[e.kind] || '');
    ico.setAttribute('aria-hidden', 'true');
    if (e.kind === 'tool') {
      if (e.name === 'Bash') {                 // show the real command when the view carries it
        d.append(el('b', '', 'Ran'), ' ', el('span', 'arg', e.detail || 'a verification check'));
      } else {
        d.append(el('b', '', VERB[e.name] || e.name), ' ', el('span', 'arg', e.detail || ''));
      }
    } else if (e.kind === 'thinking') {        // the agent's reasoning, folded under a label
      const det = el('details', 'think');
      det.append(el('summary', '', 'Thinking'), el('pre', '', (e.text || '').trim()));
      d.append(det);
    } else if (e.kind === 'output') {          // a tool's output (truncated upstream)
      d.append(el('pre', 'out', (e.text || '').trim()));
    } else if (e.kind === 'text') {
      const txt = (e.text || '').trim();
      const first = txt.split('\n')[0].replace(/^[#>*\-\s`]+/, '').replace(/[*`]/g, '');
      if (txt.includes('\n') || txt.length > 160) {  // long agent notes fold to their first line
        const det = el('details');
        det.append(el('summary', '', first.slice(0, 140)), el('pre', '', txt));
        d.append(det);
      } else d.textContent = first;
    } else d.textContent = e.msg || '';
    r.append(el('span', 't', clock(e.t)), ico, d);
    return r;
  }

  function track(e) {
    lastT = e.t;
    if (e.kind === 'stage' && live) { const w = $('working'); if (w) w.textContent = (e.text || '') + '…'; }
    if (e.kind === 'tool') {
      $('c-tools').textContent = ++tools;
      if (e.name === 'Read') { files.add(e.detail); $('c-files').textContent = files.size; }
    }
    const i = ORDER.indexOf(e.phase), step = steps[e.phase];
    if (i < 0 || !step) return;
    if (!(e.phase in started)) {
      started[e.phase] = e.t;
      ORDER.slice(0, i).forEach(p => {   // close the phases before this one and stamp how long each took
        const s = steps[p];
        s.classList.remove('active'); s.classList.add('complete');
        if (p in started && !s.dataset.closed) {
          const next = ORDER.slice(ORDER.indexOf(p) + 1).find(n => n in started);
          s.querySelector('.dur').textContent = dur(started[next] - started[p]);
          s.dataset.closed = 1;
        }
      });
      step.classList.add(e.phase === 'done' ? 'complete' : 'active');
    }
    if (e.kind === 'error') { step.classList.remove('active'); step.classList.add('failed'); }
  }

  function add(e) {
    // The feed is a fixed-height scroll box. Follow new output only when the reader is already at the
    // bottom of it, so we never fight their scrolling.
    const atBottom = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 60;
    feed.append(row(e));
    track(e);
    if (live && atBottom) feed.scrollTop = feed.scrollHeight;
  }

  const elapsed = $('elapsed');
  let timer = null;
  if (live) timer = setInterval(() => { elapsed.textContent = dur(Date.now() / 1000 - Number(body.dataset.created)); }, 1000);

  const es = new EventSource('/scan/' + body.dataset.scan + '/stream');
  es.onmessage = ev => { try { add(JSON.parse(ev.data)); } catch (_) { /* skip a malformed event */ } };
  es.addEventListener('end', () => {
    es.close();
    clearInterval(timer);
    feed.classList.remove('live');
    if (live) setTimeout(() => location.reload(), 700);          // re-render with the report
    else if (!elapsed.textContent) elapsed.textContent = dur(lastT);  // older scans have no stored duration
  });
  es.onerror = () => { if (es.readyState === EventSource.CLOSED) clearInterval(timer); };
}
