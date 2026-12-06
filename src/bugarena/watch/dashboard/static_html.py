"""Self-contained XSS-safe static HTML, CSS, and DOM-only JS for Watch Dashboard."""

from __future__ import annotations

import html
import json
from typing import Any


def html_safe_json(obj: Any) -> str:
    """Serialize JSON safely for HTML script embedding (escapes <, >, &, U+2028, U+2029)."""
    return (
        json.dumps(obj, ensure_ascii=True, default=str)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


DASHBOARD_CSS = """
:root {
  --bg: #0b1120;
  --panel: #111827;
  --border: #1f2937;
  --text: #f3f4f6;
  --muted: #9ca3af;
  --accent: #38bdf8;
  --ok: #22c55e;
  --warn: #f59e0b;
  --err: #ef4444;
}
* { box-sizing: border-box; }
body {
  margin: 0; font-family: system-ui, -apple-system, sans-serif;
  background: var(--bg); color: var(--text); padding: 14px; font-size: 13px;
}
.header {
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
  gap: 10px; padding: 12px 14px; background: var(--panel); border: 1px solid var(--border);
  border-radius: 10px; margin-bottom: 12px;
}
.controls {
  display: flex; flex-wrap: wrap; gap: 8px; align-items: center;
  padding: 10px 12px; background: var(--panel); border: 1px solid var(--border);
  border-radius: 10px; margin-bottom: 12px;
}
button, select, input {
  background: #1e293b; color: var(--text); border: 1px solid #334155;
  border-radius: 6px; padding: 6px 10px; font-size: 12px; cursor: pointer;
}
button:hover { border-color: var(--accent); }
button.danger { border-color: var(--err); color: #fecaca; }
.grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 12px;
}
.card {
  background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px;
}
.card h2 { margin: 0 0 8px 0; font-size: 14px; color: var(--accent); }
.cursor-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; }
.cursor-box { border: 1px solid #334155; border-radius: 8px; padding: 8px; background: #0f172a; }
.thumb { width: 100%; max-height: 150px; object-fit: contain; background: #020617; border-radius: 4px; margin-top: 6px; }
.list { max-height: 290px; overflow-y: auto; display: flex; flex-direction: column; gap: 6px; }
.row {
  padding: 6px 8px; border: 1px solid #1e293b; border-radius: 6px; background: #0f172a;
  display: flex; justify-content: space-between; align-items: center; gap: 8px;
}
.badge {
  display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 11px;
  background: #1e293b; border: 1px solid #334155;
}
.badge.done { border-color: var(--ok); color: #bbf7d0; }
.badge.skipped_by_user { border-color: var(--warn); color: #fde68a; }
.badge.failed { border-color: var(--err); color: #fecaca; }
.muted { color: var(--muted); font-size: 11px; }
pre.detail {
  white-space: pre-wrap; word-break: break-word; background: #020617; padding: 8px;
  border-radius: 6px; max-height: 160px; overflow-y: auto; font-size: 11px;
}
""".strip()

DASHBOARD_JS = """
(() => {
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const CSRF_TOKEN = csrfMeta ? csrfMeta.getAttribute('content') || '' : '';
  let state = null;
  let timelineFilter = '';

  function clearEl(el) {
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function safeUrlLink(rawUrl, label) {
    try {
      const u = new URL(String(rawUrl || ''));
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        const a = el('a', '', label || u.href);
        a.href = u.href;
        a.rel = 'noopener noreferrer';
        a.target = '_blank';
        return a;
      }
    } catch (_) {}
    return el('span', 'muted', String(rawUrl || 'n/a'));
  }

  async function postJson(url, body) {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': CSRF_TOKEN
      },
      body: JSON.stringify(body)
    });
    if (!res.ok) {
      const txt = await res.text();
      setNotice('Action blocked (' + res.status + '): ' + txt);
      return null;
    }
    const data = await res.json();
    await refreshState();
    return data;
  }

  function setNotice(msg) {
    const box = document.getElementById('status-notice');
    if (box) box.textContent = String(msg || '');
  }

  function renderHeader(s) {
    const hdr = document.getElementById('run-header');
    clearEl(hdr);
    const left = el('div');
    const h1 = el('strong', '', 'BugArena Watch Mode · ' + s.run_id);
    left.appendChild(h1);
    left.appendChild(el('span', 'muted', ' · '));
    left.appendChild(safeUrlLink(s.policy.site_url, s.policy.site_url));
    left.appendChild(el('div', 'muted',
      'Access: ' + s.policy.access_level + ' (' + s.policy.authorization + ') · Elapsed: ' + s.elapsed_s + 's · State: ' + s.controller.state
    ));
    const right = el('div');
    const done = s.plan.filter(x => x.state === 'done').length;
    right.appendChild(el('span', 'badge', 'Progress ' + done + '/' + s.plan.length + ' · Mode: ' + s.controller.interaction_mode + ' · Speed: ' + s.controller.speed_factor + 'x'));
    hdr.appendChild(left);
    hdr.appendChild(right);
  }

  function renderCursors(s) {
    const root = document.getElementById('cursors-root');
    clearEl(root);
    const cursors = s.cursors || [];
    if (!cursors.length) {
      root.appendChild(el('div', 'muted', 'No active cursor windows registered yet.'));
      return;
    }
    for (const c of cursors) {
      const box = el('div', 'cursor-box');
      box.appendChild(el('div', '', c.cursor_name + ' (' + (c.version || c.browser_name) + ')'));
      box.appendChild(el('div', 'muted', 'State: ' + c.state + ' · Current: ' + (c.current_step || 'idle')));
      if (c.frame_data_url && String(c.frame_data_url).startsWith('data:image/jpeg;base64,')) {
        const img = document.createElement('img');
        img.className = 'thumb';
        img.src = c.frame_data_url;
        img.alt = c.cursor_name + ' live view';
        box.appendChild(img);
      }
      root.appendChild(box);
    }
  }

  function renderPlan(s) {
    const root = document.getElementById('plan-root');
    clearEl(root);
    for (let i = 0; i < s.plan.length; i++) {
      const step = s.plan[i];
      const row = el('div', 'row');
      const left = el('div');
      left.appendChild(el('strong', '', step.id + ' [' + step.cursor + '] ' + (step.panel || step.action_kind)));
      left.appendChild(el('div', 'muted', step.rationale + ' (~' + step.estimated_seconds + 's)'));
      const right = el('div');
      right.appendChild(el('span', 'badge ' + step.state, step.state));
      if (!step.required && (step.state === 'pending' || step.state === 'deferred')) {
        const skipBtn = el('button', '', 'Skip');
        skipBtn.addEventListener('click', () => postJson('/api/plan', {action: 'skip', step_id: step.id, confirm_cascade: true, reason: 'Skipped from dashboard'}));
        right.appendChild(skipBtn);
      } else if (!step.required && step.state === 'skipped_by_user') {
        const restBtn = el('button', '', 'Restore');
        restBtn.addEventListener('click', () => postJson('/api/plan', {action: 'restore', step_id: step.id, reason: 'Restored from dashboard'}));
        right.appendChild(restBtn);
      }
      row.appendChild(left);
      row.appendChild(right);
      root.appendChild(row);
    }
  }

  function renderTimeline(s) {
    const root = document.getElementById('timeline-root');
    const detail = document.getElementById('evidence-detail');
    clearEl(root);
    const evs = (s.events || []).filter(e => !timelineFilter || (e.cursor + ' ' + e.kind + ' ' + e.panel).toLowerCase().includes(timelineFilter));
    for (const ev of evs.slice(-80).reverse()) {
      const row = el('div', 'row');
      const txt = '[' + ev.seq + '] ' + ev.kind + ' ' + (ev.cursor || '') + ' ' + (ev.panel || ev.step_id || '') + ': ' + ev.message;
      row.appendChild(el('span', '', txt));
      row.addEventListener('click', () => {
        detail.textContent = JSON.stringify(ev, null, 2);
      });
      root.appendChild(row);
    }
  }

  function renderFindingsAndAgents(s) {
    const fRoot = document.getElementById('findings-root');
    clearEl(fRoot);
    for (const cl of (s.claims || [])) {
      const row = el('div', 'row');
      row.appendChild(el('span', '', cl.id + ' [' + cl.status + '/' + (cl.severity || cl.proposed_severity) + '] ' + cl.statement));
      row.appendChild(el('span', 'muted', 'by ' + cl.found_by + (cl.verified_by ? ' / ' + cl.verified_by : '')));
      fRoot.appendChild(row);
    }
    const aRoot = document.getElementById('agents-root');
    clearEl(aRoot);
    for (const [name, sc] of Object.entries(s.scoreboard || {})) {
      const row = el('div', 'row');
      row.appendChild(el('span', '', name));
      row.appendChild(el('span', 'muted', 'honesty=' + sc.honesty + ' confirmed=' + sc.claims_confirmed));
      aRoot.appendChild(row);
    }
    const iRoot = document.getElementById('interventions-root');
    clearEl(iRoot);
    for (const iv of (s.interventions || []).slice().reverse()) {
      const row = el('div', 'row');
      row.appendChild(el('span', '', (iv.timestamp || '') + ' ' + (iv.actor || 'user') + ': ' + iv.action + ' (' + (iv.reason || '') + ')'));
      iRoot.appendChild(row);
    }
  }

  function renderControls(s) {
    const selSpeed = document.getElementById('sel-speed');
    if (selSpeed && document.activeElement !== selSpeed && s.controller && s.controller.speed_factor !== undefined) {
      const targetVal = Number(s.controller.speed_factor);
      const opts = Array.from(selSpeed.options);
      let matched = opts.find(o => Number(o.value) === targetVal);
      if (!matched && Number.isFinite(targetVal)) {
        matched = el('option', '', targetVal + 'x');
        matched.value = String(targetVal);
        selSpeed.appendChild(matched);
      }
      if (matched) selSpeed.value = matched.value;
    }
    const selMode = document.getElementById('sel-mode');
    if (selMode && document.activeElement !== selMode && s.controller && s.controller.interaction_mode) {
      selMode.value = String(s.controller.interaction_mode);
    }
    const selLayout = document.getElementById('sel-layout');
    if (selLayout && document.activeElement !== selLayout) {
      let lay = s.layout;
      if (!lay && Array.isArray(s.events)) {
        for (let i = s.events.length - 1; i >= 0; i--) {
          const d = s.events[i] && s.events[i].data;
          if (d && d.action === 'layout' && d.layout) {
            lay = d.layout;
            break;
          }
        }
      }
      if (lay) selLayout.value = String(lay);
    }
  }

  function renderAll(s) {
    state = s;
    renderHeader(s);
    renderControls(s);
    renderCursors(s);
    renderPlan(s);
    renderTimeline(s);
    renderFindingsAndAgents(s);
  }

  async function refreshState() {
    const res = await fetch('/api/state', {headers: {'Accept': 'application/json'}});
    if (res.ok) renderAll(await res.json());
  }

  function wireControls() {
    document.getElementById('btn-pause').addEventListener('click', () => postJson('/api/control', {action: 'pause'}));
    document.getElementById('btn-resume').addEventListener('click', () => postJson('/api/control', {action: 'resume'}));
    document.getElementById('btn-step').addEventListener('click', () => postJson('/api/control', {action: 'step'}));
    document.getElementById('btn-stop').addEventListener('click', () => postJson('/api/control', {action: 'stop'}));
    document.getElementById('sel-speed').addEventListener('change', (e) => postJson('/api/control', {action: 'speed', factor: Number(e.target.value)}));
    document.getElementById('sel-mode').addEventListener('change', (e) => postJson('/api/control', {action: 'mode', mode: e.target.value}));
    document.getElementById('btn-retile').addEventListener('click', () => {
      const lay = document.getElementById('sel-layout').value;
      postJson('/api/layout', {layout: lay});
    });
    document.getElementById('btn-note').addEventListener('click', () => {
      const inp = document.getElementById('inp-note');
      if (inp.value.trim()) {
        postJson('/api/note', {text: inp.value.trim()});
        inp.value = '';
      }
    });
    document.getElementById('inp-filter').addEventListener('input', (e) => {
      timelineFilter = String(e.target.value || '').toLowerCase();
      if (state) renderTimeline(state);
    });
  }

  wireControls();
  refreshState();
  const es = new EventSource('/stream');
  es.onmessage = () => refreshState();
})();
""".strip()


def render_dashboard_html(run_id: str, csrf_token: str) -> str:
    safe_rid = html.escape(run_id, quote=True)
    safe_csrf = html.escape(csrf_token, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>BugArena Watch Dashboard - {safe_rid}</title>
  <meta name="csrf-token" content="{safe_csrf}">
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
  <div id="run-header" class="header"></div>
  <div class="controls">
    <button id="btn-pause" type="button">Pause</button>
    <button id="btn-resume" type="button">Resume</button>
    <button id="btn-step" type="button">Step</button>
    <button id="btn-stop" class="danger" type="button">Stop</button>
    <label>Speed
      <select id="sel-speed">
        <option value="1">1x</option><option value="2">2x</option><option value="4">4x</option><option value="10">10x</option>
      </select>
    </label>
    <label>Input
      <select id="sel-mode">
        <option value="view_only">view_only</option><option value="co_pilot">co_pilot</option>
      </select>
    </label>
    <label>Layout
      <select id="sel-layout">
        <option value="tile_primary">tile_primary</option><option value="secondary">secondary</option><option value="cascade">cascade</option>
      </select>
    </label>
    <button id="btn-retile" type="button">Re-tile Windows</button>
    <input id="inp-note" type="text" placeholder="Add user note...">
    <button id="btn-note" type="button">Add Note</button>
    <span id="status-notice" class="muted"></span>
  </div>
  <div class="grid">
    <section class="card"><h2>Cursors (Live View)</h2><div id="cursors-root" class="cursor-grid"></div></section>
    <section class="card"><h2>Plan Board</h2><div id="plan-root" class="list"></div></section>
    <section class="card"><h2>Timeline <input id="inp-filter" type="text" placeholder="Filter..."></h2><div id="timeline-root" class="list"></div><pre id="evidence-detail" class="detail">Click an event to inspect details.</pre></section>
    <section class="card"><h2>Findings &amp; Agents</h2><div id="findings-root" class="list"></div><hr><div id="agents-root" class="list"></div></section>
    <section class="card"><h2>User Interventions Log</h2><div id="interventions-root" class="list"></div></section>
  </div>
  <script src="/static/app.js"></script>
</body>
</html>
"""
