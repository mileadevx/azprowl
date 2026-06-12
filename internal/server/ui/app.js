'use strict';

/* ════════════════════════════════════════════════════════════════════
   DEV LOG
   In-page ring buffer that captures nav clicks, fetch round-trips, JS
   errors, and runGraphSection failures so an operator can troubleshoot
   without DevTools open. Render lives in the Meta > Dev Log nav section.
   Mount this BEFORE everything else so the fetch monkey-patch covers
   every call site, including ones registered in DOMContentLoaded.
   ════════════════════════════════════════════════════════════════════ */
(function initDevLog() {
  var MAX = 500;
  window.devLog = {
    entries: [],
    paused: false,
    push: function(type, label, detail) {
      if (this.paused) return;
      this.entries.push({
        ts:     new Date().toISOString(),
        type:   type,
        label:  label || '',
        detail: detail || '',
      });
      if (this.entries.length > MAX) this.entries = this.entries.slice(-MAX);
      if (typeof window.renderDevLog === 'function') window.renderDevLog();
    },
    clear: function() {
      this.entries = [];
      if (typeof window.renderDevLog === 'function') window.renderDevLog();
    },
  };

  // ── fetch monkey-patch ───────────────────────────────────────
  // Logs the outgoing request, then logs the response with status + a
  // truncated body so the operator can see exactly what came back.
  var __origFetch = window.fetch.bind(window);
  // Background-polling URLs whose successful round-trips would drown the
  // signal: skip them on the request side and on successful responses.
  // Errors and non-2xx still log so a broken endpoint doesn't go quiet.
  var DEVLOG_NOISE_PATTERNS = [
    /\/api\/devicecode\/list(\?|$)/,
  ];
  function devLogIsNoisy(url) {
    for (var i = 0; i < DEVLOG_NOISE_PATTERNS.length; i++) {
      if (DEVLOG_NOISE_PATTERNS[i].test(url)) return true;
    }
    return false;
  }

  window.fetch = async function(input, init) {
    var url = typeof input === 'string' ? input : (input && input.url) || '';
    var method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
    var noisy = devLogIsNoisy(url);
    var reqBody = '';
    if (init && init.body) {
      try { reqBody = typeof init.body === 'string' ? init.body : String(init.body); }
      catch(_) { reqBody = '[unserialisable body]'; }
    }
    if (!noisy) window.devLog.push('api', '→ ' + method + ' ' + url, reqBody.slice(0, 600));
    try {
      var resp = await __origFetch(input, init);
      var bodyText = '';
      try {
        var clone = resp.clone();
        bodyText = await clone.text();
      } catch(_) {}
      var type = resp.ok ? 'api' : 'err';
      var arrow = resp.ok ? '← ' : '✗ ';
      // Always log non-2xx (errors matter even on noisy URLs); skip clean
      // 2xx for noisy URLs so background polling stays quiet.
      if (!noisy || !resp.ok) {
        window.devLog.push(type, arrow + resp.status + ' ' + method + ' ' + url, bodyText.slice(0, 1200));
      }
      return resp;
    } catch(err) {
      window.devLog.push('err', '✗ NETERR ' + method + ' ' + url, err && err.message ? err.message : String(err));
      throw err;
    }
  };

  // ── Global error capture ─────────────────────────────────────
  window.addEventListener('error', function(e) {
    var stack = e.error && e.error.stack ? String(e.error.stack) : '';
    window.devLog.push('err', 'JS error: ' + (e.message || 'unknown'), stack.slice(0, 800));
  });
  window.addEventListener('unhandledrejection', function(e) {
    var reason = e.reason;
    var msg   = (reason && reason.message) ? reason.message : String(reason);
    var stack = (reason && reason.stack)   ? String(reason.stack) : '';
    window.devLog.push('err', 'Unhandled rejection: ' + msg, stack.slice(0, 800));
  });
})();

/* ════════════════════════════════════════════════════════════════════
   TOAST NOTIFICATIONS
   ════════════════════════════════════════════════════════════════════ */
(function initToastContainer() {
  var container = document.createElement('div');
  container.className = 'toast-container';
  container.id = 'toastContainer';
  document.body.appendChild(container);
})();

window.toast = function(message, type) {
  type = type || 'info';
  var container = document.getElementById('toastContainer');
  var el = document.createElement('div');
  el.className = 'toast toast-' + type;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(function() {
    el.classList.add('removing');
    setTimeout(function() { el.remove(); }, 250);
  }, 3500);
};

/* Tiny copy-to-clipboard helper used by inline buttons. Wrapped on
   window so HTML onclick="copyText(...)" can reach it. */
window.copyText = function(text, label) {
  if (!navigator.clipboard) return;
  navigator.clipboard.writeText(text).then(function() {
    if (window.toast) {
      var short = (label || text).length > 40 ? (label || text).slice(0, 40) + '…' : (label || text);
      window.toast('Copied: ' + short, 'ok');
    }
  }).catch(function() {});
};

/* Reusable .copy-icon-btn handler — drop a <button class="copy-icon-btn"
   data-copy="<text>">⧉</button> anywhere in the markup and the value
   in data-copy lands on the clipboard + toasts the user. Used for the
   Device Login URLs panel; available to any other inline value worth
   copying. */
document.addEventListener('click', function(e) {
  var btn = e.target.closest('.copy-icon-btn');
  if (!btn) return;
  e.preventDefault();
  var val = btn.getAttribute('data-copy') || '';
  if (val) window.copyText(val, val);
});

/* ════════════════════════════════════════════════════════════════════
   TOKEN MINT EVENT HANDLER
   ════════════════════════════════════════════════════════════════════
   Backend recon flows emit a structured SSE line whenever they trade
   a refresh token for a scoped access token:
     [TOKEN_MINTED]|<label>|<scope>|<expires_in_seconds>
   The auth.ExchangeAndAnnounce helper in internal/auth/announce.go is
   the single source of this line — it also persists the new token to
   the bbolt store BEFORE emitting, so refreshTokenSelectors() picks
   it up on the next /api/tokens fetch.

   This handler is called from each recon's appendLine() before the
   line is rendered to the log box. Return true if consumed (skip log
   render), false to render normally. */
window.handleTokenMinted = function(line) {
  if (!line || line.indexOf('[TOKEN_MINTED]|') !== 0) return false;
  var parts = line.split('|');
  var label = parts[1] || 'minted token';
  var scope = parts[2] || '';
  var exp   = parseInt(parts[3], 10) || 0;
  var scopeShort = scope
    .replace(/^https?:\/\//, '')
    .replace('/.default', '')
    .replace('graph.microsoft.com',  'Graph')
    .replace('management.azure.com', 'ARM')
    .replace('vault.azure.net',      'Key Vault')
    .replace('storage.azure.com',    'Storage');
  var minutes = exp > 0 ? Math.round(exp / 60) + ' min' : '';
  if (window.toast) {
    window.toast('Minted: ' + label + (minutes ? ' — ' + minutes : ''), 'ok');
  }
  // Refresh the token strip + Tokens-and-Auth list so the new entry
  // appears without a page reload. Function is defined later in the
  // file but hoisted, so the reference works.
  if (typeof refreshTokenSelectors === 'function') refreshTokenSelectors();
  return true;
};

/* ════════════════════════════════════════════════════════════════════
   KEYBOARD NAVIGATION (1-9, 0 for sidebar sections)
   ════════════════════════════════════════════════════════════════════ */
(function initKeyboardNav() {
  // H1 dropped the visible "1 / 2 / 3 / O / B / E ..." shortcut spans, but the
  // muscle memory shortcuts still work: the first 9 nav-links are bound to
  // keys 1-9 by position, the 10th to 0.
  var navItems = Array.from(document.querySelectorAll('.nav-link'));
  var keyMap = {};
  navItems.forEach(function(item, i) {
    if (i < 9) keyMap[String(i + 1)] = item;
    else if (i === 9) keyMap['0'] = item;
  });

  document.addEventListener('keydown', function(e) {
    if (e.target.matches('input, select, textarea')) return;
    if (e.ctrlKey || e.altKey || e.metaKey) return;
    var item = keyMap[e.key] || keyMap[e.key.toLowerCase()];
    if (item) { e.preventDefault(); item.click(); }
  });
})();

/* ════════════════════════════════════════════════════════════════════
   COPY HELPER + MOUSE-ANCHORED CONFIRMATION BUBBLE
   The toast in the corner was too easy to miss when the click was
   nowhere near it. A small bubble that pops next to the cursor and
   drifts up confirms the copy in the same eye-line as the action.
   ════════════════════════════════════════════════════════════════════ */
var __lastMouse = { x: 0, y: 0 };
document.addEventListener('mousemove', function(e) {
  __lastMouse.x = e.clientX;
  __lastMouse.y = e.clientY;
});
// Click also primes position in case the user hits Enter on a focused
// button without moving the mouse first.
document.addEventListener('click', function(e) {
  __lastMouse.x = e.clientX;
  __lastMouse.y = e.clientY;
}, true);

function showCopyBubble(message) {
  var bubble = document.createElement('div');
  bubble.className = 'copy-bubble';
  bubble.textContent = '✓ ' + message;
  document.body.appendChild(bubble);
  // Offset slightly above + to the right of the cursor, then drift up.
  bubble.style.left = (__lastMouse.x + 12) + 'px';
  bubble.style.top  = (__lastMouse.y - 14) + 'px';
  requestAnimationFrame(function() { bubble.classList.add('drift'); });
  setTimeout(function() { bubble.remove(); }, 900);
}

window.copyWithFeedback = function(text, label) {
  navigator.clipboard.writeText(text).then(function() {
    showCopyBubble((label || 'Value') + ' copied');
  }).catch(function() {
    prompt('Copy this value:', text);
  });
};

/* ════════════════════════════════════════════════════════════════════
   NAV
   ════════════════════════════════════════════════════════════════════ */
(function initNav() {
  const items = document.querySelectorAll('.nav-link');
  items.forEach(function(item) {
    item.addEventListener('click', function() {
      items.forEach(function(i) { i.classList.remove('active'); });
      item.classList.add('active');
      const id = item.dataset.section;
      document.querySelectorAll('.section').forEach(function(s) { s.classList.remove('active'); });
      document.getElementById('sec-' + id).classList.add('active');
      document.querySelector('.content').scrollTop = 0;
      if (id !== 'tokens' && id !== 'kv' && id !== 'storage') {
        refreshTokenSelectors();
      }
      if (window.devLog) window.devLog.push('nav', 'Navigated to: ' + id, '');
      if (id === 'devlog' && typeof window.renderDevLog === 'function') window.renderDevLog();
    });
  });
})();

/* ════════════════════════════════════════════════════════════════════
   DEV LOG RENDER
   ════════════════════════════════════════════════════════════════════ */
var __devLogFilter = 'all';

// Format a single dev-log entry as paste-friendly plain text.
// Used by per-row Copy buttons and the Copy All header button.
function formatDevLogEntry(e) {
  var time;
  try { time = new Date(e.ts).toLocaleTimeString(); } catch(_) { time = e.ts; }
  var out = '[' + time + '] [' + (e.type || '').toUpperCase() + '] ' + (e.label || '');
  if (e.detail) out += '\n' + e.detail;
  return out;
}

// Holds the plain-text version of every visible row so per-row Copy
// buttons can look up by index without escaping nightmares.
var __devLogVisibleText = [];

window.copyDevLogRow = function(idx) {
  var s = __devLogVisibleText[idx];
  if (s) copyWithFeedback(s, 'Entry');
};

window.copyDevLogAll = function() {
  if (!__devLogVisibleText.length) return;
  // Render newest-on-top to match what the user sees on screen, separated
  // by blank lines for readability.
  var all = __devLogVisibleText.slice().reverse().join('\n\n');
  copyWithFeedback(all, __devLogVisibleText.length + ' entries');
};

window.renderDevLog = function() {
  var body = document.getElementById('devLogBody');
  if (!body) return;
  var entries = window.devLog.entries;
  if (__devLogFilter !== 'all') {
    entries = entries.filter(function(e) { return e.type === __devLogFilter; });
  }
  __devLogVisibleText = entries.map(formatDevLogEntry);
  if (!entries.length) {
    body.innerHTML = '<div class="dim" style="padding:24px">No entries match this filter.</div>';
    return;
  }

  // Group consecutive entries with the same type + label so a flood of
  // identical fetches collapses into one row with a ×N badge. The group
  // breaks as soon as a different entry intervenes, so the timeline is
  // preserved.
  var groups = [];
  for (var i = 0; i < entries.length; i++) {
    var e = entries[i];
    var key = e.type + '|' + e.label;
    var last = groups.length ? groups[groups.length - 1] : null;
    if (last && last.key === key) {
      last.entries.push(e);
      last.indices.push(i);
    } else {
      groups.push({ key: key, entries: [e], indices: [i] });
    }
  }

  var html = '';
  // Newest groups on top — match the existing reverse-render shape.
  for (var g = groups.length - 1; g >= 0; g--) {
    var grp     = groups[g];
    var newest  = grp.entries[grp.entries.length - 1];
    var newestI = grp.indices[grp.indices.length - 1];
    var count   = grp.entries.length;
    var newestTime = '';
    try { newestTime = new Date(newest.ts).toLocaleTimeString(); } catch(_) { newestTime = newest.ts; }
    var rowClass = 'dlog-row dlog-row-' + esc(newest.type) + (count > 1 ? ' dlog-row-grouped' : '');

    html += '<div class="' + rowClass + '">' +
      '<span class="dlog-time">' + esc(newestTime) + '</span>' +
      '<span class="dlog-badge dlog-badge-' + esc(newest.type) + '">' + esc(newest.type) + '</span>' +
      '<span class="dlog-msg">' + esc(newest.label) +
        (count > 1 ? ' <span class="dlog-count">×' + count + '</span>' : '') +
      '</span>' +
      '<button class="dlog-copy" title="Copy newest entry" onclick="copyDevLogRow(' + newestI + ')">copy</button>';

    if (count > 1) {
      // Group expansion: list every occurrence's timestamp + (truncated)
      // detail, newest first.
      var expand = '<details class="dlog-detail dlog-group-list"><summary>' + count + ' occurrences</summary><pre>';
      for (var k = grp.entries.length - 1; k >= 0; k--) {
        var ge = grp.entries[k];
        var gtime = '';
        try { gtime = new Date(ge.ts).toLocaleTimeString(); } catch(_) { gtime = ge.ts; }
        expand += esc(gtime);
        if (ge.detail) expand += '  ' + esc(ge.detail).slice(0, 200);
        expand += '\n';
      }
      expand += '</pre></details>';
      html += expand;
    } else if (newest.detail) {
      html += '<details class="dlog-detail"><summary>detail</summary><pre>' + esc(newest.detail) + '</pre></details>';
    }
    html += '</div>';
  }
  body.innerHTML = html;
};

document.addEventListener('DOMContentLoaded', function() {
  var clearBtn  = document.getElementById('devLogClearBtn');
  var pauseBtn  = document.getElementById('devLogPauseBtn');
  var filterSel = document.getElementById('devLogFilter');
  if (clearBtn) clearBtn.addEventListener('click', function() {
    window.devLog.clear();
    window.devLog.push('nav', 'Dev Log cleared', '');
  });
  if (pauseBtn) pauseBtn.addEventListener('click', function() {
    window.devLog.paused = !window.devLog.paused;
    pauseBtn.textContent = window.devLog.paused ? 'Resume' : 'Pause';
    pauseBtn.classList.toggle('btn-primary', window.devLog.paused);
    pauseBtn.classList.toggle('btn-ghost', !window.devLog.paused);
  });
  if (filterSel) filterSel.addEventListener('change', function() {
    __devLogFilter = filterSel.value;
    window.renderDevLog();
  });
});

/* ════════════════════════════════════════════════════════════════════
   UTILITIES
   ════════════════════════════════════════════════════════════════════ */
function esc(s) {
  if (s == null) return '';
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function fmt(v) { return (v == null || v === '') ? '<span style="color:#484f58">—</span>' : esc(v); }

function fmtDate(s) {
  if (!s) return '<span style="color:#484f58">—</span>';
  try { return esc(new Date(s).toLocaleString()); } catch(_) { return esc(s); }
}

function fmtSize(bytes) {
  if (bytes == null) return '—';
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024*1024) return (bytes/1024).toFixed(1) + ' KB';
  return (bytes/1024/1024).toFixed(2) + ' MB';
}

function boolBadge(v) {
  if (v === true  || v === 'true')  return '<span class="badge badge-green">Yes</span>';
  if (v === false || v === 'false') return '<span class="badge badge-red">No</span>';
  return '<span class="badge badge-gray">Unknown</span>';
}

function showStatus(prefix, state, text) {
  var el  = document.getElementById(prefix + 'Status');
  var txt = document.getElementById(prefix + 'StatusText');
  // After G3 the per-section status spans were removed (Users / SPs /
  // Groups / Roles / Devices / Apps / Caps), so runGraphSection calls
  // landing here with those prefixes would throw on a null element. Now
  // a missing status element is a silent no-op — only the master
  // 'entra' (and per-domain ARM panels) actually have DOM nodes.
  if (!el) return;
  el.className = 'status show ' + state;
  if (txt) txt.textContent = text;
  var sp = el.querySelector('.spinner');
  if (sp) sp.style.display = (state === 'running') ? 'inline-block' : 'none';
}

function hideStatus(prefix) {
  var el = document.getElementById(prefix + 'Status');
  if (el) el.className = 'status';
}

window.filterTable = function(tbodyId, q) {
  q = q.toLowerCase();
  var rows = document.getElementById(tbodyId).querySelectorAll('tr:not(.empty-row)');
  var count = 0;
  rows.forEach(function(row) {
    var match = row.textContent.toLowerCase().includes(q);
    row.style.display = match ? '' : 'none';
    if (match) count++;
  });
  // update count badge based on parent section
  var countEl = document.querySelector('[id$="Count"]');
  // find domain-specific count element
  var prefix = tbodyId.replace('Body','');
  var cntEl = document.getElementById(prefix + 'Count');
  if (cntEl) cntEl.textContent = count + ' result' + (count !== 1 ? 's' : '');
};

// Per-tab N-results badges were dropped from the toolbar — counts now
// live in the summary strip. setCount still exists as a no-op shim so
// the runGraphSection contract stays unchanged for non-Entra panels
// that may add their own count cells later, plus it pumps the strip for
// the Entra prefixes the strip knows about.
function setCount(prefix, n) {
  var el = document.getElementById(prefix + 'Count');
  if (el && /\bresults?\b/.test(el.textContent || '')) {
    // Legacy "N results" label still in place — overwrite it. Sub-tab
    // count badges (interestingCount / adminunitsCount / …) use plain
    // integers and stay untouched.
    el.textContent = n + ' result' + (n !== 1 ? 's' : '');
  } else if (el) {
    el.textContent = String(n);
  }
  // Map the runGraphSection prefixes to the seven summary-strip slots.
  var SUMMARY_MAP = {
    users:        'users',
    sps:          'sps',
    groups:       'groups',
    roles:        'roles',
    apps:         'applications',
    devices:      'devices',
    caps:         'caps',
  };
  if (SUMMARY_MAP[prefix]) setEntraCount(SUMMARY_MAP[prefix], n);
}

function emptyRow(cols, msg) {
  return '<tr class="empty-row"><td colspan="' + cols + '">' + esc(msg) + '</td></tr>';
}

/* ════════════════════════════════════════════════════════════════════
   DEVICE CODE FLOW
   ════════════════════════════════════════════════════════════════════ */
(function initDeviceCode() {
  var clientSel = document.getElementById('dcClientId');
  var customField = document.getElementById('dcCustomClientIdField');

  clientSel.addEventListener('change', function() {
    customField.style.display = clientSel.value === 'custom' ? 'flex' : 'none';
  });

  // Scope preset -> custom-scope input visibility.
  var scopeSel = document.getElementById('dcScopePreset');
  var scopeCustomField = document.getElementById('dcCustomScopeField');
  if (scopeSel && scopeCustomField) {
    scopeSel.addEventListener('change', function() {
      scopeCustomField.style.display = scopeSel.value === 'custom' ? 'flex' : 'none';
    });
  }

  document.getElementById('dcForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    var tenantId = document.getElementById('dcTenantId').value.trim();
    var clientId = clientSel.value === 'custom'
      ? document.getElementById('dcCustomClientId').value.trim()
      : clientSel.value;
    var dcScopeSel = document.getElementById('dcScopePreset');
    var scope = (dcScopeSel && dcScopeSel.value === 'custom')
      ? document.getElementById('dcScope').value.trim()
      : (dcScopeSel ? dcScopeSel.value : 'https://graph.microsoft.com/.default offline_access');
    if (!scope) scope = 'https://graph.microsoft.com/.default offline_access';

    if (!tenantId || !clientId) {
      toast('Tenant ID and Client ID are required.', 'warn');
      return;
    }

    var btn = document.getElementById('dcStartBtn');
    btn.disabled = true;
    showStatus('dc', 'running', 'Requesting device code...');

    var startResp;
    try {
      var r = await fetch('/api/devicecode/start', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({tenantId: tenantId, clientId: clientId, scope: scope}),
      });
      startResp = await r.json();
      if (!r.ok) throw new Error(startResp.error || r.statusText);
    } catch(err) {
      showStatus('dc', 'error', '\u2717 ' + err.message);
      btn.disabled = false;
      return;
    }

    showStatus('dc', 'done', '\u2713 Session started — code ' + (startResp.userCode || '?') + '');
    btn.disabled = false;
    refreshSessions(); // immediate render so the new row appears

    // Backend already drives the polling via SSE; we open a stream so the
    // table refreshes promptly when this session finishes (token saved,
    // declined, expired). Polling at 5s catches everything else.
    var es = new EventSource('/api/devicecode/stream/' + startResp.sessionId);
    es.addEventListener('done', async function() {
      es.close();
      await loadTokens();
      refreshSessions();
    });
    es.addEventListener('error', function() {
      es.close();
      refreshSessions();
    });
    es.onerror = function() {
      if (es.readyState === EventSource.CLOSED) return;
      es.close();
      refreshSessions();
    };
  });

  /* ── standard session table — polls every 5s ────────────── */
  var FOCI_NAMES = (typeof FOCI_CLIENTS !== 'undefined') ? FOCI_CLIENTS : {};

  function shortDateTime(iso) {
    if (!iso || iso.startsWith('0001-01-01')) return '\u2014';
    try {
      var d = new Date(iso);
      return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) +
        '  ' + d.toLocaleDateString([], { month: 'short', day: 'numeric' });
    } catch(_) { return iso; }
  }

  // Page-size cap keeps the sessions table from pushing the stored
  // tokens / selected-token panels below the fold. Anything beyond
  // the first PAGE_SIZE rows lives on later pages reachable via the
  // pager strip injected under the table.
  var DC_PAGE_SIZE = 5;
  var dcCurrentPage = 1;

  function renderDcPager(totalRows) {
    var pager = document.getElementById('dcSessionsPager');
    if (!pager) return;
    var totalPages = Math.max(1, Math.ceil(totalRows / DC_PAGE_SIZE));
    if (totalPages <= 1) { pager.innerHTML = ''; return; }
    if (dcCurrentPage > totalPages) dcCurrentPage = totalPages;
    var html = '';
    for (var p = 1; p <= totalPages; p++) {
      var on = p === dcCurrentPage ? ' dc-pager-btn-on' : '';
      html += '<button type="button" class="dc-pager-btn' + on + '" data-dc-page="' + p + '">' + p + '</button>';
    }
    pager.innerHTML = html;
  }

  document.addEventListener('click', function(e) {
    var btn = e.target.closest('.dc-pager-btn');
    if (!btn) return;
    var p = parseInt(btn.getAttribute('data-dc-page'), 10);
    if (!isNaN(p)) {
      dcCurrentPage = p;
      refreshSessions();
    }
  });

  async function refreshSessions() {
    var tbody = document.getElementById('dcSessionsBody');
    if (!tbody) return;
    var rows;
    try {
      var r = await fetch('/api/devicecode/list');
      if (!r.ok) throw new Error(await r.text());
      rows = await r.json();
    } catch(err) {
      return; // silent — next tick will retry
    }
    if (!rows || rows.length === 0) {
      tbody.innerHTML = '<tr class="empty-row"><td colspan="8">No sessions yet. Start a device code flow above.</td></tr>';
      renderDcPager(0);
      return;
    }
    // Slice into the current page window. rows[] is newest-first so
    // page 1 always shows the most recent sessions.
    var totalRows = rows.length;
    var totalPages = Math.max(1, Math.ceil(totalRows / DC_PAGE_SIZE));
    if (dcCurrentPage > totalPages) dcCurrentPage = totalPages;
    var startIdx = (dcCurrentPage - 1) * DC_PAGE_SIZE;
    var pageRows = rows.slice(startIdx, startIdx + DC_PAGE_SIZE);
    var html = '';
    pageRows.forEach(function(s, i) {
      var idx = startIdx + i;
      var seqId = totalRows - idx;
      var clientName = FOCI_NAMES[s.clientId] || (s.clientId || '').slice(0, 12);
      var status = s.status || 'pending';
      var codeCell = s.userCode
        ? '<span class="dc-code-cell">' + esc(s.userCode) + '</span>' +
          "<button class=\"dc-copy-inline\" title=\"Copy code\" onclick='event.stopPropagation();copyWithFeedback(" + JSON.stringify(s.userCode) + ", \"Code\")'>\u29C9</button>"
        : '<span class="dim">\u2014</span>';
      var actions = '';
      if (status === 'pending') {
        actions = "<button class='btn-danger btn-sm' onclick='dcCancelSession(" + JSON.stringify(s.sessionId) + ")'>Cancel</button>";
      } else if (status === 'approved' && s.resultingTokenId) {
        actions = "<button class='btn-ghost btn-sm' onclick='doSetActive(" + JSON.stringify(s.resultingTokenId) + ");doSelectTokenRow(" + JSON.stringify(s.resultingTokenId) + ")'>View Token</button>";
      } else if (status === 'failed') {
        var msg = s.errorMessage || 'failed';
        if (msg.length > 50) msg = msg.slice(0, 50) + '\u2026';
        actions = '<span class="dim small" title="' + esc(s.errorMessage || '') + '">' + esc(msg) + '</span>';
      } else if (status === 'expired') {
        actions = '<span class="dim small">expired</span>';
      } else if (status === 'cancelled') {
        actions = '<span class="dim small">cancelled</span>';
      }
      html += '<tr class="dc-row dc-row-' + status + '">' +
        '<td class="dim">' + seqId + '</td>' +
        '<td>' + esc(s.label || '') + '</td>' +
        '<td>' + codeCell + '</td>' +
        '<td>' + esc(clientName) + '</td>' +
        '<td><span class="dc-st dc-st-' + status + '">' + status + '</span></td>' +
        '<td class="dim small">' + shortDateTime(s.startedAt) + '</td>' +
        '<td class="dim small">' + shortDateTime(s.deadline) + '</td>' +
        '<td>' + actions + '</td>' +
      '</tr>';
    });
    tbody.innerHTML = html;
    renderDcPager(totalRows);
  }

  window.dcCancelSession = async function(id) {
    try {
      await fetch('/api/devicecode/' + encodeURIComponent(id) + '/cancel', { method: 'POST' });
    } catch(_) {}
    refreshSessions();
  };

  // Initial pull, then every 5 seconds.
  refreshSessions();
  setInterval(refreshSessions, 5000);
})();

/* ════════════════════════════════════════════════════════════════════
   TOKEN STORE
   ════════════════════════════════════════════════════════════════════ */
var storedTokens = [];

/* ── azpToken: global active token engine ────────────────── */
window.azpToken = (function() {
  var STORAGE_KEY = 'azp.activeTokenId';
  function getActiveId() { return localStorage.getItem(STORAGE_KEY) || ''; }
  function getActive() {
    var id = getActiveId();
    if (!id) return null;
    return (storedTokens || []).find(function(t) { return t.id === id; }) || null;
  }
  function setActive(id) {
    if (id) localStorage.setItem(STORAGE_KEY, id);
    else localStorage.removeItem(STORAGE_KEY);
    document.dispatchEvent(new CustomEvent('azp:token-change'));
  }
  function clearActive() { setActive(''); }
  return { getActiveId: getActiveId, getActive: getActive, setActive: setActive, clearActive: clearActive };
})();

/* ── Identity strip render ───────────────────────────────── */

// Plain-text countdown with a deliberate cadence: seconds visible inside
// the last 10 minutes so the operator sees the timer actually ticking,
// minutes-only above that to keep the chip narrow.
function formatCountdown(msLeft) {
  if (msLeft < 0) return 'EXPIRED';
  var sec = Math.floor(msLeft / 1000);
  var hr  = Math.floor(sec / 3600);
  var min = Math.floor((sec % 3600) / 60);
  var s   = sec % 60;
  if (hr > 0)     return hr + 'h ' + min + 'm';
  if (sec >= 600) return min + 'm';
  if (sec >= 60)  return min + ':' + (s < 10 ? '0' : '') + s;
  return sec + 's';
}

function renderIdentityStrip() {
  var card     = document.getElementById('identityCard');
  var meta     = document.getElementById('identityMeta');
  var countdown = document.getElementById('identityCountdown');
  var refreshBtn = document.getElementById('identityRefreshBtn');
  if (!card) return;
  card.classList.remove('expiring', 'expired');

  var t = window.azpToken.getActive();
  if (!t) {
    card.classList.add('empty');
    card.innerHTML = '<span>— no active token —</span>';
    if (meta)      meta.textContent = '';
    if (countdown) countdown.style.display = 'none';
    if (refreshBtn) refreshBtn.style.display = 'none';
    return;
  }
  card.classList.remove('empty');

  var label = t.label || 'unknown';
  var idShort = (t.id || '').substring(0, 8);
  card.innerHTML =
    '<span>' + esc(label) + '</span>' +
    '<span class="token-id">' + esc(idShort) + '</span>';

  var msLeft = null;
  if (t.expiresAt) {
    msLeft = new Date(t.expiresAt).getTime() - Date.now();
    if (msLeft < 0) {
      card.classList.add('expired');
    } else if (msLeft < 10 * 60 * 1000) {
      card.classList.add('expiring');
    }
  }

  if (countdown) {
    if (msLeft !== null) {
      countdown.style.display = '';
      countdown.textContent = formatCountdown(msLeft);
      countdown.classList.toggle('expired',  msLeft < 0);
      countdown.classList.toggle('expiring', msLeft >= 0 && msLeft < 10 * 60 * 1000);
    } else {
      countdown.style.display = 'none';
    }
  }
  if (refreshBtn) {
    refreshBtn.style.display = t.refreshToken ? '' : 'none';
  }

  if (meta) {
    var scope = (t.scopes || '').split(' ')[0] || '';
    meta.textContent = scope;
  }
}

// Tick the countdown chip every second so the operator sees the live
// drain instead of a static "47 min remaining". The renderIdentityStrip
// itself only fires on token-change, so we update text + classes in place.
(function startIdentityCountdownTicker() {
  setInterval(function() {
    var t = window.azpToken && window.azpToken.getActive && window.azpToken.getActive();
    var countdown = document.getElementById('identityCountdown');
    var card      = document.getElementById('identityCard');
    if (!t || !countdown || !card || !t.expiresAt) return;
    var msLeft = new Date(t.expiresAt).getTime() - Date.now();
    countdown.textContent = formatCountdown(msLeft);
    countdown.classList.toggle('expired',  msLeft < 0);
    countdown.classList.toggle('expiring', msLeft >= 0 && msLeft < 10 * 60 * 1000);
    card.classList.toggle('expired',  msLeft < 0);
    card.classList.toggle('expiring', msLeft >= 0 && msLeft < 10 * 60 * 1000);
  }, 1000);
})();

// Wire the strip's Refresh button to /api/tokens/{id}/refresh. The
// existing doRefreshToken already handles the request + loadTokens
// roundtrip; we wrap it for an inline status affordance.
document.addEventListener('DOMContentLoaded', function() {
  var btn = document.getElementById('identityRefreshBtn');
  if (!btn) return;
  btn.addEventListener('click', async function() {
    var t = window.azpToken && window.azpToken.getActive && window.azpToken.getActive();
    if (!t || !t.id) return;
    var labelEl = document.getElementById('identityRefreshLabel');
    var orig = labelEl ? labelEl.textContent : 'Refresh';
    btn.disabled = true;
    if (labelEl) labelEl.textContent = 'Refreshing…';
    try {
      var r = await fetch('/api/tokens/' + encodeURIComponent(t.id) + '/refresh', { method: 'POST' });
      if (!r.ok) throw new Error(await r.text());
      await loadTokens();
      refreshTokenSelectors();
      if (labelEl) labelEl.textContent = '✓ Refreshed';
    } catch(err) {
      if (labelEl) labelEl.textContent = '✗ ' + (err.message || 'failed').slice(0, 30);
      toast('Refresh failed: ' + (err.message || err), 'error');
    }
    setTimeout(function() {
      if (labelEl) labelEl.textContent = orig;
      btn.disabled = false;
    }, 1800);
  });
});

document.addEventListener('azp:token-change', function() {
  renderIdentityStrip();
  renderTokenTable();
});

window.addEventListener('storage', function(e) {
  if (e.key === 'azp.activeTokenId') {
    renderIdentityStrip();
    renderTokenTable();
  }
});

document.addEventListener('DOMContentLoaded', function() {
  var card = document.getElementById('identityCard');
  if (card) {
    card.addEventListener('click', function() {
      var navItem = document.querySelector('.nav-link[data-section="tokens"]');
      if (navItem) navItem.click();
    });
  }

  // Detail panel inner tabs (Info / JWT / FOCI Exchange) on the Tokens page.
  document.querySelectorAll('.id-tab[data-detail-tab]').forEach(function(btn) {
    btn.addEventListener('click', function() {
      var target = btn.getAttribute('data-detail-tab');
      document.querySelectorAll('.id-tab[data-detail-tab]').forEach(function(b) {
        b.classList.toggle('id-tab-on', b === btn);
      });
      document.querySelectorAll('.detail-pane').forEach(function(p) {
        p.classList.toggle('active', p.getAttribute('data-detail-pane') === target);
      });
    });
  });

  // Entra ID sub-tabs .
  document.querySelectorAll('.sv-ftab[data-entra-tab]').forEach(function(btn) {
    btn.addEventListener('click', function() {
      var target = btn.getAttribute('data-entra-tab');
      document.querySelectorAll('.sv-ftab[data-entra-tab]').forEach(function(b) {
        b.classList.toggle('sv-ftab-on', b === btn);
      });
      document.querySelectorAll('.entra-tab-pane').forEach(function(p) {
        p.classList.toggle('active', p.getAttribute('data-entra-pane') === target);
      });
      if (window.devLog) window.devLog.push('nav', 'Entra tab: ' + target, '');
    });
  });

  // Storage page Enumerate: kicks the storageForm SSE pipeline. The
  // Findings table is the primary surface; per-row Browse buttons
  // lazy-load the containers / blobs / viewer cards inline.
  var storageRunBtn = document.getElementById('storageRunBtn');
  if (storageRunBtn) {
    storageRunBtn.addEventListener('click', function() {
      var form = document.getElementById('storageForm');
      if (form) form.dispatchEvent(new Event('submit', { cancelable: true }));
    });
  }

  // Collapsible nav groups (Auth / Post-Auth / Meta + Post-Auth's two
  // sub-groups). Click any .nav-group-head or .nav-subgroup-head to
  // toggle the group's body. State persists in localStorage so the
  // layout the user picked survives reloads. Caret swaps ▾ ↔ ▸.
  (function initNavGroups() {
    var STORAGE_KEY = 'azp.nav.collapsed.v1';
    var collapsed = {};
    try {
      var raw = localStorage.getItem(STORAGE_KEY);
      if (raw) collapsed = JSON.parse(raw) || {};
    } catch (e) { collapsed = {}; }

    document.querySelectorAll('[data-group-key]').forEach(function(grp) {
      var key = grp.getAttribute('data-group-key');
      var isSub = grp.classList.contains('nav-subgroup');
      var openClass = isSub ? 'nav-subgroup-open' : 'nav-group-open';
      if (collapsed[key]) {
        grp.classList.remove(openClass);
      } else {
        grp.classList.add(openClass);
      }
      var caret = grp.querySelector(':scope > [data-group-toggle] .nav-group-caret');
      if (caret) caret.textContent = collapsed[key] ? '▸' : '▾';
    });

    document.querySelectorAll('[data-group-toggle]').forEach(function(head) {
      head.addEventListener('click', function() {
        var grp = head.closest('[data-group-key]');
        if (!grp) return;
        var key = grp.getAttribute('data-group-key');
        var isSub = grp.classList.contains('nav-subgroup');
        var openClass = isSub ? 'nav-subgroup-open' : 'nav-group-open';
        var wasOpen = grp.classList.contains(openClass);
        grp.classList.toggle(openClass, !wasOpen);
        collapsed[key] = wasOpen;
        try { localStorage.setItem(STORAGE_KEY, JSON.stringify(collapsed)); } catch (e) {}
        var caret = head.querySelector('.nav-group-caret');
        if (caret) caret.textContent = wasOpen ? '▸' : '▾';
        if (window.devLog) window.devLog.push('nav', (wasOpen ? 'Collapsed' : 'Expanded') + ' nav group: ' + key, '');
      });
    });
  })();

  // Exit button — POST /api/shutdown then show gravestone.
  var exitBtn = document.getElementById('exitBtn');
  if (exitBtn) {
    exitBtn.addEventListener('click', async function() {
      if (!confirm('Stop the azprowl server? Stored tokens stay on disk.')) return;
      try {
        await fetch('/api/shutdown', { method: 'POST' });
      } catch (_) { /* server tears down the connection — expected */ }
      setTimeout(function() {
        document.body.innerHTML =
          '<div style="padding:48px;font-family:sans-serif;color:#adbac7;background:#1c2128;height:100vh">' +
          '<h1>AzProwl stopped</h1><p>Server process exited. Close this tab or restart azprowl.exe.</p></div>';
      }, 300);
    });
  }
});

window.doSetActive = function(id) {
  window.azpToken.setActive(id);
};

async function loadTokens() {
  try {
    var r = await fetch('/api/tokens');
    if (!r.ok) throw new Error(await r.text());
    storedTokens = await r.json() || [];
  } catch(e) {
    storedTokens = [];
    console.error('loadTokens:', e);
  }
  // If active token id no longer exists in storedTokens, clear it.
  var activeId = window.azpToken.getActiveId();
  if (activeId && !storedTokens.find(function(t) { return t.id === activeId; })) {
    window.azpToken.clearActive();
  }
  renderTokenTable();
  renderIdentityStrip();
}

// Locally-selected token id — drives the JWT Inspector center panel.
// Separate from window.azpToken.getActiveId() which drives every service panel.
var jwtSelectedId = null;

window.doSelectTokenRow = function(id) {
  jwtSelectedId = id;
  renderTokenRows();
  renderJWT();
};

function renderTokenRows() {
  var ul = document.getElementById('tokenRows');
  if (!ul) return;
  if (!storedTokens || storedTokens.length === 0) {
    ul.innerHTML = '<li class="empty-msg">No tokens stored yet. Start a device code flow or add one on the right.</li>';
    return;
  }
  var activeId = window.azpToken.getActiveId();
  var html = '';
  storedTokens.forEach(function(t) {
    var isActive = t.id === activeId;
    var isSelected = t.id === jwtSelectedId;
    var classes = ['identity-row'];
    if (isSelected) classes.push('identity-row-on');
    if (isActive) classes.push('identity-row-active');

    var activeBtn = isActive
      ? "<button class='token-active-btn token-active-btn-on' title='Click to clear active' onclick='event.stopPropagation();doSetActive(\"\")'>Active</button>"
      : "<button class='token-active-btn' title='Use this token for every service panel' onclick='event.stopPropagation();doSetActive(" + JSON.stringify(t.id) + ")'>Set Active</button>";

    var exp = '';
    if (t.expiresAt) {
      var ms = new Date(t.expiresAt).getTime() - Date.now();
      if (ms < 0) exp = '<span style="color:#f87171;font-weight:600">expired</span>';
      else if (ms < 600000) exp = '<span style="color:#f6c177">' + Math.round(ms/60000) + 'm left</span>';
      else exp = '<span class="dim">' + Math.round(ms/60000) + 'm left</span>';
    }

    var firstScope = (t.scopes || '').split(' ')[0] || '';
    var scopeShort = firstScope.replace('https://', '').replace('/.default', '').replace('graph.microsoft.com', 'Graph').replace('management.azure.com', 'ARM').replace('vault.azure.net', 'KV').replace('storage.azure.com', 'Storage');

    html += "<li class='" + classes.join(' ') + "'" +
      " onclick='doSelectTokenRow(" + JSON.stringify(t.id) + ")'>" +
      '<div class="identity-row-head">' +
        '<span class="identity-row-label">' + esc(t.label || 'unknown') + '</span>' +
        activeBtn +
      '</div>' +
      '<div class="identity-row-meta">' +
        '<span class="dim">' + esc((t.id||'').substring(0,8)) + '</span>' +
        (scopeShort ? '<span class="badge badge-gray" style="font-size:9px">' + esc(scopeShort) + '</span>' : '') +
        (exp || '') +
        '<span style="margin-left:auto;display:inline-flex;gap:4px">' +
          "<button class='btn-ghost btn-sm' style='padding:1px 5px' onclick='event.stopPropagation();doRefreshToken(" + JSON.stringify(t.id) + ")' title='Refresh'>&#8635;</button>" +
          "<button class='btn-danger btn-sm' style='padding:1px 5px' onclick='event.stopPropagation();doDeleteToken(" + JSON.stringify(t.id) + ")' title='Delete'>Del</button>" +
        '</span>' +
      '</div>' +
    '</li>';
  });
  ul.innerHTML = html;
}

// Back-compat alias so existing callers keep working.
function renderTokenTable() { renderTokenRows(); }

function refreshTokenSelectors() {
  // After E3, the JWT Inspector reads from jwtSelectedId (set by clicking a
  // row in the Tokens page), not a dropdown. Every other panel uses
  // window.azpToken.getActiveId(). Nothing to populate here, but the function
  // still exists because loadTokens() calls it after a refresh and other
  // modules listen for that contract.
  if (typeof renderJWT === 'function') renderJWT();
}

window.doDeleteToken = async function(id) {
  if (!confirm('Delete this token?')) return;
  try {
    var r = await fetch('/api/tokens/' + encodeURIComponent(id), { method: 'DELETE' });
    if (!r.ok) throw new Error(await r.text());
    await loadTokens();
    refreshTokenSelectors();
  } catch(e) { toast('Delete failed: ' + e.message, 'error'); }
};

window.doRefreshToken = async function(id) {
  try {
    var r = await fetch('/api/tokens/' + encodeURIComponent(id) + '/refresh', { method: 'POST' });
    if (!r.ok) throw new Error(await r.text());
    await loadTokens();
    refreshTokenSelectors();
  } catch(e) { toast('Refresh failed: ' + e.message, 'error'); }
};

window.doRenameToken = async function(id) {
  var t = (storedTokens || []).find(function(x) { return x.id === id; });
  if (!t) return;
  var newLabel = window.prompt('Rename token:', t.label || '');
  if (newLabel === null) return; // cancelled
  newLabel = newLabel.trim();
  if (!newLabel) { toast('Label cannot be empty.', 'warn'); return; }
  if (newLabel === t.label) return; // no change
  try {
    var r = await fetch('/api/tokens/' + encodeURIComponent(id) + '/label', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ label: newLabel }),
    });
    if (!r.ok) {
      var msg = await r.text();
      try { msg = JSON.parse(msg).error || msg; } catch(_) {}
      throw new Error(msg);
    }
    // Update the local cache + every surface that renders the label.
    t.label = newLabel;
    renderTokenRows();
    renderIdentityStrip();
    renderJWT();
  } catch(err) {
    toast('Rename failed: ' + err.message, 'error');
  }
};

document.getElementById('refreshTokenListBtn').addEventListener('click', async function() {
  await loadTokens();
  refreshTokenSelectors();
});

// Add Token form
document.getElementById('addTokenForm').addEventListener('submit', async function(e) {
  e.preventDefault();
  var btn = document.getElementById('addTokenBtn');
  btn.disabled = true;
  showStatus('addToken', 'running', 'Exchanging…');

  var body = {
    refreshToken: document.getElementById('tRefreshToken').value.trim(),
    clientId:     document.getElementById('tClientId').value.trim(),
    tenantId:     document.getElementById('tTenantId').value.trim(),
  };
  if (!body.refreshToken || !body.clientId || !body.tenantId) {
    showStatus('addToken', 'error', 'All fields required');
    btn.disabled = false;
    return;
  }
  try {
    var r = await fetch('/api/tokens', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!r.ok) throw new Error(await r.text());
    var t = await r.json();
    showStatus('addToken', 'done', '\u2713 Saved as "' + (t.label||'unknown') + '"');
    document.getElementById('addTokenForm').reset();
    await loadTokens();
    refreshTokenSelectors();
  } catch(e) {
    showStatus('addToken', 'error', '\u2717 ' + e.message);
  }
  btn.disabled = false;
});

/* ════════════════════════════════════════════════════════════════════
   JWT INSPECTOR
   ════════════════════════════════════════════════════════════════════ */
(function initJWTInspector() {
  // Tab switching.
  document.getElementById('jwtTabs').addEventListener('click', function(e) {
    var btn = e.target.closest('.tab-btn');
    if (!btn) return;
    document.querySelectorAll('#jwtTabs .tab-btn').forEach(function(b) { b.classList.remove('active'); });
    btn.classList.add('active');
    var target = btn.dataset.tab;
    document.getElementById('jwtRaw').classList.toggle('active', target === 'jwtRaw');
    document.getElementById('jwtDecoded').classList.toggle('active', target === 'jwtDecoded');
  });
})();

function decodeJWTPart(b64url) {
  try {
    var s = b64url.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    return JSON.parse(atob(s));
  } catch(_) { return null; }
}

// Friendly names for well-known first-party client IDs. Mirrored from
// IdentityBar CLIENT_SHORT map.
var FOCI_CLIENTS = {
  '1950a258-227b-4e31-a9cf-717495945fc2': 'Azure PowerShell',
  '04b07795-8ddb-461a-bbee-02f9e1bf7b46': 'Azure CLI',
  '1fec8e78-bce4-4aaf-ab1b-5451cc387264': 'Teams',
  'd3590ed6-52b3-4102-aeff-aad2292ab01c': 'Microsoft Office',
  '9ba1a5c7-f17a-4de9-a1f1-6178c8d51223': 'Edge',
  'ab9b8c07-8f02-4f72-87fa-80105867a763': 'OneDrive Sync',
  '4813382a-8fa7-425e-ab75-3b753aab3abb': 'Authenticator',
  'ecd6b820-32c2-49b6-98a6-444530e5a77a': 'Outlook Desktop',
  '872cd9fa-d31f-45e0-9eab-6e460a02d1f1': 'Visual Studio',
  'af124e86-4e96-495a-b70a-90f90ab96707': 'OneDrive iOS',
  '14d82eec-204b-4c2f-b7e8-296a70dab67e': 'Microsoft Graph PowerShell',
};

// Well-known directory role template IDs → friendly name. Extends
// TIER0_ROLE_TEMPLATES to cover non-tier-0 roles that still show in wids.
var ROLE_TEMPLATES = {
  '62e90394-69f5-4237-9190-012177145e10': 'Global Administrator',
  'e8611ab8-c189-46e8-94e1-60213ab1f814': 'Privileged Role Administrator',
  'fe930be7-5e62-47db-91af-98c3a49a38b1': 'User Administrator',
  '194ae4cb-b126-40b2-bd5b-6091b380977d': 'Security Administrator',
  '729827e3-9c14-49f7-bb1b-9608f156bbb8': 'Helpdesk Administrator',
  '7be44c8a-adaf-4e2a-84d6-ab2649e08a13': 'Privileged Authentication Administrator',
  '158c047a-c907-4556-b7ef-446551a6b5f7': 'Cloud Application Administrator',
  '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3': 'Application Administrator',
  '29232cdf-9323-42fd-ade2-1d097af3e4de': 'Exchange Administrator',
  'f28a1f50-f6e7-4571-818b-6a12f2af6b6c': 'SharePoint Administrator',
  '69091246-20e8-4a56-aa4d-066075b2a7a8': 'Teams Administrator',
  'b0f54661-2d74-4c50-afa3-1ec803f12efe': 'Billing Administrator',
  '17315797-102d-40b4-93e0-432062caca18': 'Compliance Administrator',
  'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9': 'Conditional Access Administrator',
  '966707d0-3269-4727-9be2-8c3a10f19b9d': 'Password Administrator',
  '4a5d8f65-41da-4de4-8968-e035b65339cf': 'Reports Reader',
  '88d8e3e3-8f55-4a1e-953a-9b9898b8876b': 'Directory Readers',
  'f023fd81-a637-4b56-95fd-791ac0226033': 'Service Support Administrator',
  '5d6b6bb7-de71-4623-b4af-96380a352509': 'Security Reader',
};

function rowsKv(payload, fields) {
  var html = '';
  fields.forEach(function(f) {
    var raw = payload[f.key];
    if (raw === undefined || raw === null || raw === '') return;
    var val = f.fmt ? f.fmt(raw, payload) : esc(String(raw));
    html += '<dt title="' + esc(f.key) + '">' + esc(f.label) + '</dt><dd>' + val + '</dd>';
  });
  return html;
}

// Tracks which token id last drove a notes-textarea load so re-renders
// from azp:token-change don't wipe in-progress edits.
var __lastNotesTokenId = null;

window.renderJWT = function() {
  var t = jwtSelectedId ? storedTokens.find(function(x) { return x.id === jwtSelectedId; }) : null;
  var empty       = document.getElementById('jwtEmptyState');
  var body        = document.getElementById('detailBody');
  var detailTabs  = document.getElementById('detailTabs');
  var notesBox    = document.getElementById('infoNotes');
  var notesField  = document.getElementById('tokenNotesField');
  var notesStatus = document.getElementById('tokenNotesStatus');

  if (!t) {
    if (empty)      empty.style.display      = '';
    if (body)       body.style.display       = 'none';
    if (detailTabs) detailTabs.style.display = 'none';
    if (notesBox)   notesBox.style.display   = 'none';
    __lastNotesTokenId = null;
    return;
  }

  if (empty)      empty.style.display      = 'none';
  if (body)       body.style.display       = '';
  if (detailTabs) detailTabs.style.display = '';
  if (notesBox)   notesBox.style.display   = '';

  // Only reload the textarea when the *selected* token id actually changes —
  // this keeps in-progress edits intact when something else (Set Active,
  // token-change event, etc.) triggers a re-render.
  if (notesField && t.id !== __lastNotesTokenId) {
    notesField.value = t.notes || '';
    if (notesStatus) notesStatus.textContent = '';
    __lastNotesTokenId = t.id;
  }

  // ── Info pane ────────────────────────────────────────────
  var info = document.getElementById('infoKv');
  if (info) {
    var expStr = '(no expiry)';
    if (t.expiresAt) {
      var d = new Date(t.expiresAt);
      var ms = d.getTime() - Date.now();
      expStr = d.toLocaleString() + (ms < 0
        ? ' (EXPIRED)'
        : ' (' + Math.round(ms/60000) + 'm left)');
    }
    var clientName = FOCI_CLIENTS[t.clientId] ? ' <span class="badge badge-blue">' + esc(FOCI_CLIENTS[t.clientId]) + '</span>' : '';
    var activeIdNow = window.azpToken.getActiveId();
    var isActiveSelected = t.id === activeIdNow;
    var activeBtn = isActiveSelected
      ? "<button class=\"btn-ghost btn-sm\" onclick='doSetActive(\"\")' title=\"Clear active token\">\u2605 Clear active</button>"
      : "<button class=\"btn-primary btn-sm\" onclick='doSetActive(" + JSON.stringify(t.id) + ")' title=\"Set this token as the active token for every service panel\">\u2606 Set Active</button>";
    var labelCell = esc(t.label || 'unknown') +
      " <button class='token-rename-btn' title='Rename this token' onclick='doRenameToken(" + JSON.stringify(t.id) + ")'>edit</button>";
    info.innerHTML =
      '<dt>Label</dt><dd>' + labelCell + '</dd>' +
      '<dt>ID</dt><dd>' + esc(t.id || '') + '</dd>' +
      '<dt>Tenant ID</dt><dd>' + esc(t.tenantId || '') + '</dd>' +
      '<dt>Client ID</dt><dd>' + esc(t.clientId || '') + clientName + '</dd>' +
      '<dt>Scopes</dt><dd>' + esc(t.scopes || '') + '</dd>' +
      '<dt>Expires</dt><dd>' + esc(expStr) + '</dd>' +
      '<dt>&nbsp;</dt><dd style="padding-top:4px">' + activeBtn + '</dd>';
  }

  // ── Decode access token once for the three panes below ──
  var parts = (t.accessToken || '').split('.');
  var header  = parts.length >= 2 ? decodeJWTPart(parts[0])  : null;
  var payload = parts.length >= 2 ? decodeJWTPart(parts[1])  : null;
  var hasClaims = !!(payload && typeof payload === 'object');

  // ── Identity pane ────────────────────────────────────────
  var idEmpty = document.getElementById('identityEmptyClaims');
  var idBody  = document.getElementById('identityBody');
  if (!hasClaims) {
    if (idEmpty) idEmpty.style.display = '';
    if (idBody)  idBody.style.display  = 'none';
  } else {
    if (idEmpty) idEmpty.style.display = 'none';
    if (idBody)  idBody.style.display  = '';
    var idKv = document.getElementById('identityKv');
    if (idKv) {
      idKv.innerHTML = rowsKv(payload, [
        { label: 'UPN',              key: 'upn' },
        { label: 'Preferred Name',   key: 'preferred_username' },
        { label: 'Display Name',     key: 'name' },
        { label: 'Given Name',       key: 'given_name' },
        { label: 'Family Name',      key: 'family_name' },
        { label: 'Email',            key: 'email' },
        { label: 'Object ID',        key: 'oid' },
        { label: 'Tenant ID',        key: 'tid' },
        { label: 'Tenant Region',    key: 'tenant_region_scope' },
        { label: 'Identity Type',    key: 'idtyp',
          fmt: function(v) { return '<span class="badge badge-gray">' + esc(String(v)) + '</span>'; } },
        { label: 'On-prem SID',      key: 'onprem_sid',
          fmt: function(v) { return '<span class="mono">' + esc(String(v)) + '</span> <span class="badge badge-yellow" style="font-size:9px">HYBRID</span>'; } },
        { label: 'Job Title',        key: 'jobtitle' },
        { label: 'Department',       key: 'dept' },
        { label: 'IP Address',       key: 'ipaddr' },
        { label: 'Auth Methods',     key: 'amr',
          fmt: function(v) { return Array.isArray(v)
            ? v.map(function(a) { return '<span class="badge badge-gray" style="font-size:10px">' + esc(a) + '</span>'; }).join(' ')
            : esc(String(v)); } },
        { label: 'MFA',              key: 'mfa',
          fmt: function() { return '<span class="badge badge-green">verified</span>'; } },
        { label: 'Issued At',        key: 'iat',
          fmt: function(v) { return new Date(v * 1000).toLocaleString(); } },
        { label: 'Not Before',       key: 'nbf',
          fmt: function(v) { return new Date(v * 1000).toLocaleString(); } },
        { label: 'Token Expiry',     key: 'exp',
          fmt: function(v) {
            var ms = (v * 1000) - Date.now();
            var when = new Date(v * 1000).toLocaleString();
            if (ms < 0) return when + ' <span class="badge badge-red">EXPIRED</span>';
            if (ms < 600000) return when + ' <span class="badge badge-yellow">' + Math.round(ms/60000) + 'm left</span>';
            return when + ' <span class="badge badge-green">' + Math.round(ms/60000) + 'm left</span>';
          } },
      ]);
    }
  }

  // ── Capabilities pane ───────────────────────────────────
  var capEmpty = document.getElementById('capabilitiesEmpty');
  var capBody  = document.getElementById('capabilitiesBody');
  if (!hasClaims) {
    if (capEmpty) capEmpty.style.display = '';
    if (capBody)  capBody.style.display  = 'none';
  } else {
    if (capEmpty) capEmpty.style.display = 'none';
    if (capBody)  capBody.style.display  = '';
    var capKv = document.getElementById('capabilitiesKv');
    if (capKv) {
      var azp = payload.azp || payload.appid;
      var azpName = azp ? FOCI_CLIENTS[azp] : '';
      capKv.innerHTML = rowsKv(payload, [
        { label: 'Audience',      key: 'aud',
          fmt: function(v) { return '<span class="badge badge-blue">' + esc(String(v)) + '</span>'; } },
        { label: 'Issuer',        key: 'iss' },
        { label: 'App ID',        key: 'appid',
          fmt: function(v) { return esc(String(v)) + (FOCI_CLIENTS[v] ? ' <span class="badge badge-blue">' + esc(FOCI_CLIENTS[v]) + '</span> <span class="badge badge-yellow" style="font-size:9px">FOCI</span>' : ''); } },
        { label: 'Authorized Party', key: 'azp',
          fmt: function(v) { return esc(String(v)) + (FOCI_CLIENTS[v] ? ' <span class="badge badge-blue">' + esc(FOCI_CLIENTS[v]) + '</span> <span class="badge badge-yellow" style="font-size:9px">FOCI</span>' : ''); } },
        { label: 'App ID Acronym', key: 'app_displayname' },
        { label: 'Auth Class',    key: 'acr' },
        { label: 'Token Version', key: 'ver' },
      ]) || '<dt>—</dt><dd><span class="dim">no aud/iss/azp on this token</span></dd>';
    }

    // Scopes — split scp string into chips.
    var scopesEl = document.getElementById('capabilitiesScopes');
    if (scopesEl) {
      var scp = payload.scp || payload.scope || '';
      if (scp) {
        var chips = String(scp).split(/\s+/).filter(Boolean).map(function(s) {
          return '<span class="badge badge-gray" style="font-size:11px;margin:2px">' + esc(s) + '</span>';
        }).join('');
        scopesEl.innerHTML =
          '<div class="kv-grid"><dt>Delegated Scopes</dt><dd>' + (chips || '<span class="dim">none</span>') + '</dd></div>';
      } else if (payload.roles) {
        // App-only token uses roles instead of scp.
        var appRoles = (payload.roles || []).map(function(r) {
          return '<span class="badge badge-blue" style="font-size:11px;margin:2px">' + esc(r) + '</span>';
        }).join('');
        scopesEl.innerHTML =
          '<div class="kv-grid"><dt>App Permissions</dt><dd>' + (appRoles || '<span class="dim">none</span>') + '</dd></div>';
      } else {
        scopesEl.innerHTML = '';
      }
    }

    // wids — well-known directory role template IDs the principal holds.
    var rolesEl = document.getElementById('capabilitiesRoles');
    if (rolesEl) {
      var wids = payload.wids || [];
      if (wids && wids.length) {
        var rolesHtml = wids.map(function(w) {
          var name = ROLE_TEMPLATES[w];
          var isTier0 = !!TIER0_ROLE_TEMPLATES[w];
          var badge = isTier0 ? 'badge-red' : name ? 'badge-yellow' : 'badge-gray';
          var label = name ? esc(name) + ' <span class="mono dim" style="font-size:10px">' + esc(w.substring(0,8)) + '</span>'
                            : '<span class="mono">' + esc(w) + '</span>';
          var tier0Mark = isTier0 ? ' <span class="badge badge-red" style="font-size:9px">TIER 0</span>' : '';
          return '<div style="margin:3px 0"><span class="badge ' + badge + '">' + label + '</span>' + tier0Mark + '</div>';
        }).join('');
        rolesEl.innerHTML =
          '<div class="kv-grid"><dt>Directory Roles (wids)</dt><dd>' + rolesHtml + '</dd></div>';
      } else {
        rolesEl.innerHTML = '';
      }
    }
  }

  // ── JWT pane (raw + decoded) ─────────────────────────────
  var rawAccess  = document.getElementById('jwtRawAccess');
  var rawRefresh = document.getElementById('jwtRawRefresh');
  var decoded    = document.getElementById('jwtDecodedBox');

  rawAccess.textContent  = t.accessToken  || '(none)';
  rawRefresh.textContent = t.refreshToken || '(none)';

  if (!hasClaims) {
    decoded.innerHTML = '<span style="color:var(--color-fg-dim)">Access token is not a JWT.</span>';
    return;
  }
  var jwtHtml = '';
  jwtHtml += '<div class="jwt-section-label">Header</div>';
  jwtHtml += '<span class="jwt-header-color">' + esc(JSON.stringify(header, null, 2)) + '</span>';
  jwtHtml += '\n<div class="jwt-section-label" style="margin-top:12px">Payload</div>';
  jwtHtml += '<span class="jwt-payload-color">' + esc(JSON.stringify(payload, null, 2)) + '</span>';
  jwtHtml += '\n<div class="jwt-section-label" style="margin-top:12px">Signature</div>';
  jwtHtml += '<span class="jwt-sig-color">' + esc(parts[2] || '') + '</span>';
  decoded.innerHTML = jwtHtml;
};

window.copyJWT = function(which) {
  var t = jwtSelectedId ? storedTokens.find(function(x) { return x.id === jwtSelectedId; }) : null;
  if (!t) return;
  var val = which === 'access' ? (t.accessToken || '') : (t.refreshToken || '');
  copyWithFeedback(val, which === 'access' ? 'Access token' : 'Refresh token');
};

/* ════════════════════════════════════════════════════════════════════
   AZURE ENUMERATION — Entra-style table + inline detail expansion
   Mirrors docs/style-contract.md. Severity bucket lives on the row's
   data (already classified server-side by enum.AnalyzePermissions +
   overallRisk), badges paint the cells, clicking a row reveals an
   inline expansion below it with the per-bucket permissions list.
   ════════════════════════════════════════════════════════════════════ */
// Category-scoped global — consumed by ENTRA_DATA_ACCESSORS so the shared
// downloadEntra(JSON/CSV) export wires + entraDetailFor enrichment can
// find the resource set without exposing a new top-level surface.
var gComputeData = [];

(function initCompute() {
  var logEl       = document.getElementById('enumLog');
  var enumBtn     = document.getElementById('enumBtn');
  var resultsCard = document.getElementById('enumResultsCard');
  var tbody       = document.getElementById('enumTbody');
  var countBadge  = document.getElementById('enumCount');
  var searchInput = document.getElementById('enumSearch');
  var hideLow     = document.getElementById('enumHidelow');
  var logMeta     = document.getElementById('enumLogMeta');
  var activeES    = null;
  var startTime   = null;
  var lineCount   = 0;

  // ── Severity bucket ─────────────────────────────────────────────
  // Backend already buckets perms into critical/high/medium and picks an
  // overall risk via overallRisk(). The SSE line ships per-bucket counts
  // (crit/high/med) plus the original risk string. We re-derive from
  // counts so the bucket matches the cell counts shown — keeps the
  // visual signal self-consistent even when overallRisk would cap at
  // 'high' on non-priv resource types.
  window.computeSev = function(r) {
    if (!r)            return 'none';
    if (r.crit  > 0)   return 'critical';
    if (r.high  > 0)   return 'high';
    if (r.med   > 0)   return 'medium';
    if (r.total > 0)   return 'low';
    return 'none';
  };

  function setSummary(rows) {
    var el = document.getElementById('enumSummary');
    if (!el) return;
    var nC = 0, nH = 0, nM = 0, nL = 0, nA = 0;
    rows.forEach(function(r) {
      var s = window.computeSev(r);
      if (s === 'critical') nC++;
      else if (s === 'high') nH++;
      else if (s === 'medium') nM++;
      else if (s === 'low') nL++;
      if (r.admin) nA++;
    });
    var setCount = function(cat, n) {
      var c = el.querySelector('.count[data-cat="' + cat + '"]');
      if (c) {
        c.textContent = String(n);
        c.classList.toggle('count-zero', n === 0);
      }
    };
    setCount('total',    rows.length);
    setCount('critical', nC);
    setCount('high',     nH);
    setCount('medium',   nM);
    setCount('low',      nL);
    setCount('admin',    nA);
    var meta = document.getElementById('enumSummaryMeta');
    if (meta) {
      var d = new Date();
      var pad = function(n) { return n < 10 ? '0' + n : '' + n; };
      meta.textContent = 'Last activity: ' +
        d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' +
        pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
    }
  }

  // Risk bubble — bigger pill than the inline .entra-badge, anchored
  // in its own column. CSS in #sec-compute bumps padding + radius so
  // the severity reads at a glance from across the table.
  function sevBubble(sev) {
    if (sev === 'critical') return '<span class="entra-badge entra-badge-bubble entra-badge-danger">Critical</span>';
    if (sev === 'high')     return '<span class="entra-badge entra-badge-bubble entra-badge-warn">High</span>';
    if (sev === 'medium')   return '<span class="entra-badge entra-badge-bubble entra-badge-accent">Medium</span>';
    if (sev === 'low')      return '<span class="entra-badge entra-badge-bubble">Low</span>';
    return '<span class="entra-badge entra-badge-bubble" style="opacity:.5">None</span>';
  }

  // Humanize the verbose Azure resource type into something operators
  // can scan. Falls back to the last segment for anything not in the
  // map ("Microsoft.Foo/bar/baz" → "baz").
  var AZ_TYPE_NAMES = {
    'Microsoft.Resources/subscriptions':         'Subscription',
    'Microsoft.Resources/resourceGroups':        'Resource Group',
    'Microsoft.Storage/storageAccounts':         'Storage Account',
    'Microsoft.KeyVault/vaults':                 'Key Vault',
    'Microsoft.Compute/virtualMachines':         'Virtual Machine',
    'Microsoft.Compute/disks':                   'Managed Disk',
    'Microsoft.Compute/virtualMachineScaleSets': 'VM Scale Set',
    'Microsoft.Web/sites':                       'Web App / Function',
    'Microsoft.Web/serverFarms':                 'App Service Plan',
    'Microsoft.Network/virtualNetworks':         'Virtual Network',
    'Microsoft.Network/networkSecurityGroups':   'NSG',
    'Microsoft.Network/publicIPAddresses':       'Public IP',
    'Microsoft.Network/networkInterfaces':       'Network Interface',
    'Microsoft.Logic/workflows':                 'Logic App',
    'Microsoft.ContainerService/managedClusters':'AKS Cluster',
    'Microsoft.Sql/servers':                     'SQL Server',
    'Microsoft.DocumentDB/databaseAccounts':     'Cosmos DB',
    'Microsoft.Authorization/roleAssignments':   'Role Assignment',
    'Microsoft.ManagedIdentity/userAssignedIdentities': 'Managed Identity',
    'Microsoft.Automation/automationAccounts':   'Automation Account',
    'Microsoft.RecoveryServices/vaults':         'Recovery Services Vault',
  };
  function humanType(t) {
    if (!t) return '';
    if (AZ_TYPE_NAMES[t]) return AZ_TYPE_NAMES[t];
    var parts = t.split('/');
    return parts[parts.length - 1] || t;
  }

  // Truncate a full ARM perm string down to the operation name —
  // "Microsoft.Storage/storageAccounts/listKeys/action" → "listKeys".
  function shortPerm(p) {
    if (!p) return '';
    var parts = p.split('/');
    if (parts.length >= 2 && parts[parts.length - 1] === 'action') return parts[parts.length - 2];
    if (parts.length >= 2 && parts[parts.length - 1] === 'read')   return parts[parts.length - 2] + '/read';
    if (parts.length >= 2 && parts[parts.length - 1] === 'write')  return parts[parts.length - 2] + '/write';
    if (parts.length >= 2 && parts[parts.length - 1] === 'delete') return parts[parts.length - 2] + '/delete';
    return parts[parts.length - 1] || p;
  }

  // Pick the highest-severity perm to surface inline in the Findings
  // cell. Operators want the worst thing first, not an alphabetical
  // sample.
  function topPerm(r) {
    if (r.critPerms && r.critPerms.length) return { sev: 'critical', name: r.critPerms[0] };
    if (r.highPerms && r.highPerms.length) return { sev: 'high',     name: r.highPerms[0] };
    if (r.medPerms  && r.medPerms.length)  return { sev: 'medium',   name: r.medPerms[0] };
    return null;
  }

  // Findings column — top perm shown as a colored chip with its sev,
  // plus an overflow chip listing remaining counts at lower severities.
  // Replaces the four numeric Crit/High/Med/Total columns.
  function findingsCell(r) {
    var tp = topPerm(r);
    if (!tp) {
      if (r.admin) return '<span class="entra-badge entra-badge-danger" title="Owner / admin-equivalent">Owner</span>';
      return '<span class="dim small">No critical/high/medium findings</span>';
    }
    var sevCls =
      tp.sev === 'critical' ? 'entra-badge-danger' :
      tp.sev === 'high'     ? 'entra-badge-warn' :
                              'entra-badge-accent';
    var html = '<span class="entra-badge ' + sevCls + '" title="' + esc(tp.name) + '">' +
               esc(shortPerm(tp.name)) + '</span>';
    var bits = [];
    var extraCrit = (r.crit || 0) - (tp.sev === 'critical' ? 1 : 0);
    var extraHigh = (r.high || 0) - (tp.sev === 'high'     ? 1 : 0);
    var extraMed  = (r.med  || 0) - (tp.sev === 'medium'   ? 1 : 0);
    if (extraCrit > 0) bits.push(extraCrit + ' more crit');
    if (extraHigh > 0) bits.push(extraHigh + ' high');
    if (extraMed  > 0) bits.push(extraMed  + ' med');
    if (bits.length) {
      html += ' <span class="dim small compute-findings-overflow">+ ' + bits.join(' &middot; ') + '</span>';
    }
    if (r.admin) html += ' <span class="entra-badge entra-badge-danger" title="Owner / admin-equivalent">Owner</span>';
    return html;
  }

  // Strict compute-type filter removed (was hiding resources the
  // summary strip had already counted, leaving the table empty while
  // the chips showed non-zero counts). The page label stays "Compute"
  // to match the nav slot, but the table shows every ARM resource
  // the principal can read — same scope the backend enumerator walks.

  function renderResults() {
    var q = (searchInput.value || '').toLowerCase();
    var hide = hideLow.checked;
    var rows = (gComputeData || []).filter(function(r) {
      var sev = window.computeSev(r);
      if (hide && sev === 'low') return false;
      if (q) {
        var hay = (r.name + ' ' + r.type + ' ' + r.id).toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
    rows = sortBySeverity(rows, window.computeSev, 'name');
    countBadge.textContent = rows.length + ' / ' + (gComputeData || []).length;
    if (rows.length === 0) {
      tbody.innerHTML = '<tr class="empty-row"><td colspan="3">No results</td></tr>';
      return;
    }
    var html = '';
    rows.forEach(function(r) {
      var sev = window.computeSev(r);
      var rowCls = entraRowCls(sev);
      var nameJson = JSON.stringify(r.name || '');
      html += '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') +
        ' data-row-id="' + esc(r.id || '') + '" data-cat="compute">' +
        '<td>' + sevBubble(sev) + '</td>' +
        '<td><div class="compute-resource-name"><b>' + esc(r.name || '') + '</b>' +
              '<button type="button" class="btn-ghost btn-sm compute-copy-btn" title="Copy resource name" ' +
              'onclick="event.stopPropagation();copyText(' + esc(nameJson) + ',' + esc(nameJson) + ')">Copy</button>' +
              '</div>' +
              '<div class="compute-resource-type dim small">' + esc(humanType(r.type)) + '</div></td>' +
        '<td class="compute-findings-cell">' + findingsCell(r) + '</td>' +
        '</tr>';
    });
    tbody.innerHTML = html;
  }

  searchInput.addEventListener('input', renderResults);
  hideLow.addEventListener('change', renderResults);

  function classifyLine(t) {
    if (t.startsWith('[!!!]'))                          return 'line-fail';
    if (t.startsWith('[!!]'))                           return 'line-fail';
    if (t.startsWith('[+]'))                            return 'line-ok';
    if (t.startsWith('[-]'))                            return 'line-fail';
    if (t.startsWith('[!]'))                            return 'line-warn';
    if (t.startsWith('[*]'))                            return 'line-info';
    if (t.startsWith('###') || t.startsWith('# '))     return 'line-banner';
    if (t.startsWith('===') || t.startsWith('   ===')) return 'line-sep';
    if (t.startsWith('!!!'))                            return 'line-fail';
    if (t.indexOf('CRITICAL:') !== -1)                  return 'line-fail';
    if (t.indexOf('HIGH:') !== -1)                      return 'line-fail';
    if (t.indexOf('ADMINISTRATOR ACCESS') !== -1)       return 'line-fail';
    return 'line-plain';
  }

  var inResults = false;
  function appendLine(text) {
    if (window.handleTokenMinted && window.handleTokenMinted(text)) return;
    if (text === '___ENUM_RESULTS_START___') {
      inResults = true;
      gComputeData = [];
      return;
    }
    if (text === '___ENUM_RESULTS_END___') {
      inResults = false;
      finishRun();
      return;
    }
    if (inResults && text.startsWith('ENUMRES|')) {
      var parts = text.split('|');
      var crit = parseInt(parts[6]) || 0;
      var high = parseInt(parts[7]) || 0;
      var med  = parseInt(parts[8]) || 0;
      gComputeData.push({
        id:        parts[1],
        name:      parts[2],
        type:      parts[3],
        risk:      parts[4],
        admin:     parts[5] === 'true',
        crit:      crit,
        high:      high,
        med:       med,
        total:     crit + high + med,
        critPerms: parts[9]  ? parts[9].split(',')  : [],
        highPerms: parts[10] ? parts[10].split(',') : [],
        medPerms:  parts[11] ? parts[11].split(',') : [],
      });
      return;
    }

    var span = document.createElement('span');
    span.className = 'line ' + classifyLine(text);
    span.textContent = text;
    logEl.appendChild(span);
    logEl.appendChild(document.createTextNode('\n'));
    logEl.scrollTop = logEl.scrollHeight;
    lineCount++;
    if (logMeta) logMeta.textContent = lineCount + ' lines';
  }

  // Findings push for Most Interesting roll-up. Spec: any resource with
  // at least 1 critical permission lands in gFindings['Azure Resources'].
  // The Entra renderInteresting() doesn't wire this category yet —
  // populating the global keeps the data available for cross-page
  // summaries without touching the Entra tab.
  function pushAzureFindings(rows) {
    clearFindings('Azure Resources');
    rows.forEach(function(r) {
      if ((r.crit || 0) > 0) {
        pushFinding('Azure Resources', 'critical', r.name,
          r.crit + ' critical permission(s) on ' + r.type +
            (r.admin ? ' (Owner/Admin)' : ''),
          {
            resourceId: r.id,
            type:       r.type,
            critCount:  r.crit,
            highCount:  r.high,
            admin:      !!r.admin,
          });
      }
    });
  }

  function finishRun() {
    if (gComputeData.length > 0) {
      resultsCard.style.display = '';
      renderResults();
      setSummary(gComputeData);
      pushAzureFindings(gComputeData);
      // Persist the successful run — survives reload + token switch
      // until another successful enumeration replaces it.
      try { window.SECTION_CACHES && window.SECTION_CACHES.compute.persist(); } catch (_) {}
    }
  }

  enumBtn.addEventListener('click', async function(e) {
    e.preventDefault();
    var tokenId = window.azpToken.getActiveId();
    if (!tokenId) { toast('No active token — set one on the Tokens page.', 'warn'); return; }
    if (activeES) { activeES.close(); activeES = null; }

    enumBtn.disabled = true;
    logEl.textContent = '';
    lineCount = 0;
    if (logMeta) logMeta.textContent = '';
    // Don't pre-clear gComputeData / tbody / summary — the live SSE
    // resets them on `___ENUM_RESULTS_START___` and finishRun() rewrites
    // them on `___ENUM_RESULTS_END___`. If the run fails before either
    // fires (auth blow-up, network drop) the previous successful run's
    // data stays visible instead of being silently wiped.
    startTime = Date.now();
    showStatus('enum', 'running', 'Enumerating subscriptions + resources + permissions…');

    try {
      var resp = await fetch('/enum-run', {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({ tokenId: tokenId }),
      });
      if (!resp.ok) {
        var errText = await resp.text();
        appendLine('[-] Server error: ' + errText);
        showStatus('enum', 'error', '\u2717 Server error: ' + (errText || resp.status));
        enumBtn.disabled = false;
        return;
      }
      var data = await resp.json();
      activeES = new EventSource('/enum-stream/' + data.id);
      activeES.onmessage = function(ev) {
        try { appendLine(JSON.parse(ev.data)); } catch(_) { appendLine(ev.data); }
      };
      activeES.addEventListener('done', function() {
        activeES.close(); activeES = null;
        var elapsed = ((Date.now() - startTime)/1000).toFixed(1);
        var nC = 0, nH = 0, nM = 0;
        gComputeData.forEach(function(r) {
          var s = window.computeSev(r);
          if (s === 'critical') nC++;
          else if (s === 'high') nH++;
          else if (s === 'medium') nM++;
        });
        if (gComputeData.length === 0) {
          showStatus('enum', 'done', '\u2713 Done \u2014 0 resources read (token may lack ARM permissions) \u2014 ' + elapsed + 's');
        } else {
          showStatus('enum', 'done',
            '\u2713 Enumerated ' + gComputeData.length + ' resources (' +
            nC + ' critical, ' + nH + ' high, ' + nM + ' medium) \u2014 ' + elapsed + 's');
        }
        enumBtn.disabled = false;
      });
      activeES.onerror = function() {
        if (activeES) { activeES.close(); activeES = null; }
        showStatus('enum', 'error', '\u2717 Connection lost \u2014 stream dropped, check the log for the last reachable phase');
        enumBtn.disabled = false;
      };
    } catch(err) {
      appendLine('[-] ' + err.message);
      showStatus('enum', 'error', '\u2717 ' + err.message);
      enumBtn.disabled = false;
    }
  });
})();

// Note: Azure Enum's accessor lives inside the ENTRA_DATA_ACCESSORS
// object literal below (it has to — `var` only hoists the declaration,
// not the {} initializer, so assigning here before the literal runs
// would throw "Cannot set properties of undefined").

// Parallel click delegator scoped to #sec-compute. The Entra handler
// is hardcoded to '#sec-entra tr[data-row-id]'; rather than generalize
// it (which would touch the Entra tab against the contract), this is
// an additive sibling handler with the same toggle/swap/inject logic.
(function attachComputeClick() {
  var __azExpandedKey = null;
  document.addEventListener('click', function(e) {
    var tr = e.target.closest('#sec-compute tr[data-row-id]');
    if (!tr) return;
    if (e.target.closest('button, a, .dlog-copy, .copy-code-btn, [onclick]')) return;
    var rowId = tr.dataset.rowId;
    var cat = tr.dataset.cat;
    var localBody = tr.parentElement;
    var key = cat + ':' + rowId;

    localBody.querySelectorAll('tr.entra-detail-row').forEach(function(d) { d.remove(); });
    localBody.querySelectorAll('tr.entra-row-selected').forEach(function(r) { r.classList.remove('entra-row-selected'); });

    if (__azExpandedKey === key) { __azExpandedKey = null; return; }

    __azExpandedKey = key;
    tr.classList.add('entra-row-selected');

    var html = entraDetailFor(cat, rowId);
    if (!html) { __azExpandedKey = null; tr.classList.remove('entra-row-selected'); return; }

    var detailTr = document.createElement('tr');
    detailTr.className = 'entra-detail-row';
    var td = document.createElement('td');
    td.colSpan = tr.children.length;
    td.innerHTML = html;
    detailTr.appendChild(td);
    tr.after(detailTr);
  });
})();

/* ════════════════════════════════════════════════════════════════════
   KV RECON (log streaming)
   ════════════════════════════════════════════════════════════════════ */
/* KEY VAULT RECON
   Inline 2-level navigable table (Vaults -> Secrets/Certs) per the style
   contract. Backend still streams human log lines to the <details> log
   box; the structured Result is fetched from /api/kv/result/:id after
   the SSE done event and pumped into the inline tables. */
var gKVData = [];           // [{vault, secrets[], certs[]}] - vault rows
var gKVActiveVault = null;  // currently-drilled vault name (string)

(function initKV() {
  var logEl    = document.getElementById('kvLog');
  var logMeta  = document.getElementById('kvLogMeta');
  var runBtn   = document.getElementById('kvRunBtn');
  var clearBtn = document.getElementById('kvClearBtn');
  var lineCount = 0;
  var activeES  = null;
  var activeRunId = null;
  var startTime = null;
  var timerIv   = null;

  function classifyLine(t) {
    if (t.startsWith('[+]'))                            return 'line-ok';
    if (t.startsWith('[-]'))                            return 'line-fail';
    if (t.startsWith('[!]'))                            return 'line-warn';
    if (t.startsWith('[*]'))                            return 'line-info';
    if (t.startsWith('###') || t.startsWith('# '))     return 'line-banner';
    if (t.startsWith('===') || t.startsWith('   ===')) return 'line-sep';
    return 'line-plain';
  }

  function appendLine(text) {
    if (window.handleTokenMinted && window.handleTokenMinted(text)) return;
    lineCount++;
    var span = document.createElement('span');
    span.className   = 'line ' + classifyLine(text);
    span.textContent = text;
    logEl.appendChild(span);
    logEl.appendChild(document.createTextNode('\n'));
    logEl.scrollTop = logEl.scrollHeight;
    logMeta.textContent = lineCount + ' lines';
  }

  clearBtn.addEventListener('click', function() {
    logEl.textContent = '';
    lineCount = 0;
    logMeta.textContent = '';
  });

  // The Run button sits in the page-title header (outside the form),
  // associated via form="kvForm". Submit fires the same flow whether the
  // operator clicks the button or hits Enter inside the form.
  document.getElementById('kvForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    await startRun();
  });
  runBtn.addEventListener('click', function(e) {
    if (runBtn.type !== 'submit') { e.preventDefault(); startRun(); }
  });

  async function startRun() {
    var tokenId    = window.azpToken.getActiveId();
    var vaultName  = document.getElementById('kvVaultName').value.trim();
    // Output path is fixed server-side now (./loot/kv); the input is gone.
    var outputPath = '';

    if (!tokenId) {
      toast('No active token — set one on the Tokens page.', 'warn');
      return;
    }
    if (activeES) { activeES.close(); activeES = null; }

    runBtn.disabled     = true;
    logEl.textContent   = '';
    lineCount = 0;
    logMeta.textContent = '';
    startTime = Date.now();
    clearInterval(timerIv);

    // No pre-clear of gKVData / vault cards / findings here. If the run
    // fails before renderKV() lands, the previous successful run's
    // tables + summary stay on screen instead of blanking. renderKV()
    // overwrites gKVData on success (line 2048) and calls
    // clearFindings('Key Vault') itself before re-pushing.
    document.getElementById('kvBreadcrumb').textContent = 'Enumerating vaults via ARM + data-plane…';

    timerIv = setInterval(function() {
      var s = ((Date.now() - startTime)/1000).toFixed(0);
      document.getElementById('kvStatusText').textContent = 'Enumerating vaults via ARM + data-plane… ' + s + 's';
    }, 1000);
    showStatus('kv', 'running', 'Enumerating vaults via ARM + data-plane… 0s');

    try {
      var resp = await fetch('/run', {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({tokenId: tokenId, vaultName: vaultName, outputPath: outputPath}),
      });
      if (!resp.ok) {
        clearInterval(timerIv);
        appendLine('[-] Server error: ' + await resp.text());
        showStatus('kv', 'error', '✗ Error');
        runBtn.disabled = false;
        return;
      }
      var data = await resp.json();
      activeRunId = data.id;
      activeES = new EventSource('/stream/' + data.id);
      activeES.onmessage = function(ev) {
        try { appendLine(JSON.parse(ev.data)); } catch(_) { appendLine(ev.data); }
      };
      activeES.addEventListener('done', async function() {
        activeES.close(); activeES = null;
        clearInterval(timerIv);
        var elapsed = ((Date.now() - startTime)/1000).toFixed(1);
        try {
          var rr = await fetch('/api/kv/result/' + encodeURIComponent(activeRunId));
          if (!rr.ok) throw new Error('result fetch failed: HTTP ' + rr.status);
          var result = await rr.json();
          renderKV(result, elapsed);
        } catch (err) {
          showStatus('kv', 'error', '✗ Result fetch failed — ' + err.message + ' (' + elapsed + 's)');
        }
        runBtn.disabled = false;
      });
      activeES.onerror = function() {
        if (activeES) { activeES.close(); activeES = null; }
        clearInterval(timerIv);
        showStatus('kv', 'error', '✗ Connection lost');
        runBtn.disabled = false;
      };
    } catch(err) {
      clearInterval(timerIv);
      appendLine('[-] ' + err.message);
      showStatus('kv', 'error', '✗ Error');
      runBtn.disabled = false;
    }
  }
})();

/* Key Vault severity helpers
   Per-row severity buckets follow the contract. The bubbles paint, the
   row itself stays flat - same rule the Entra section enforces.

   Vault buckets:
     critical: vault has secrets with no expiry set
     high:     accessible + holds 50+ secrets (large blast radius)
     medium:   vault has expired secrets (config drift)
     low:      no enabled secrets at all (deleted/disabled signal)
     none:     rest

   Secret buckets:
     critical: name matches /password|key|secret|token|pwd|cred/i AND no expiry
     high:     no expiry set
     medium:   expired or expires within 30 days
     none:     rest
*/
function kvVaultSev(v) {
  var secrets = (v && v.secrets) || [];
  var anyEnabledSecret = secrets.some(function(s) { return s.enabled; });
  if (secrets.length > 0 && !anyEnabledSecret) return 'low';

  var nowSec = Math.floor(Date.now() / 1000);
  var hasNoExpiry = secrets.some(function(s) { return !s.error && s.exp === 0; });
  if (hasNoExpiry) return 'critical';
  if (secrets.length >= 50) return 'high';
  var hasExpired = secrets.some(function(s) { return !s.error && s.exp > 0 && s.exp < nowSec; });
  if (hasExpired) return 'medium';
  return 'none';
}

function kvSecretSev(s) {
  if (!s) return 'none';
  if (s.error) return 'medium';   // retrieval failure = config drift signal
  var nowSec = Math.floor(Date.now() / 1000);
  var dangerName = /password|key|secret|token|pwd|cred/i.test(s.name || '');
  var noExpiry = s.exp === 0;
  if (dangerName && noExpiry)                                return 'critical';
  if (noExpiry)                                              return 'high';
  if (s.exp > 0 && s.exp < nowSec)                           return 'medium';
  if (s.exp > 0 && s.exp - nowSec < 30 * 86400)              return 'medium';
  return 'none';
}

function kvSevBadge(sev) { return sevBadgeUniform(sev); }

function kvBoolBadge(b) {
  if (b === true  || b === 'true')  return '<span class="entra-badge entra-badge-ok">YES</span>';
  if (b === false || b === 'false') return '<span class="entra-badge entra-badge-warn">NO</span>';
  return '<span class="dim small">—</span>';
}

// Main render invoked once the SSE done event fires and the structured
// result is fetched. Populates the vaults table, surfaces Most-Interesting
// candidates, and writes the action-narrative status line.
function renderKV(result, elapsedSec) {
  var vaults = (result && result.vaults) || [];
  gKVData = vaults.slice();
  gKVActiveVault = null;

  clearFindings('Key Vault');
  var nowSec = Math.floor(Date.now() / 1000);
  var noExpiryVaults = 0;
  var expiredVaults  = 0;
  vaults.forEach(function(v) {
    var secrets = v.secrets || [];
    var noExp = secrets.filter(function(s) { return !s.error && s.exp === 0; });
    var exp   = secrets.filter(function(s) { return !s.error && s.exp > 0 && s.exp < nowSec; });
    if (noExp.length) noExpiryVaults++;
    if (exp.length)   expiredVaults++;
    var sev = kvVaultSev(v);
    var extras = { vaultUri: v.vaultUri || '', resourceGroup: v.resourceGroup || '', location: v.location || '' };
    if (sev === 'critical') {
      var dangerous = secrets.filter(function(s) { return kvSecretSev(s) === 'critical'; });
      var why = noExp.length + ' secret(s) without expiry';
      if (dangerous.length) why += ' (incl. ' + dangerous.length + ' password/key-named)';
      pushFinding('Key Vault', 'critical', v.name, why, extras);
    } else if (sev === 'high') {
      pushFinding('Key Vault', 'high', v.name, secrets.length + ' secrets in a single vault — large blast radius', extras);
    } else if (sev === 'medium' && exp.length) {
      pushFinding('Key Vault', 'medium', v.name, exp.length + ' expired secret(s) — config drift', extras);
    }
  });
  // renderInteresting reads gFindings globally; refresh so the Entra
  // Most Interesting tab picks up Key Vault rollups on its next view.
  try { if (typeof renderInteresting === 'function') renderInteresting(); } catch (_) {}

  // Action-narrative status line per the contract.
  var msg;
  if (result && result.error) {
    msg = '✗ ' + result.error + ' (' + elapsedSec + 's)';
    showStatus('kv', 'error', msg);
  } else if (vaults.length === 0) {
    msg = '⚠ No Key Vaults found (' + elapsedSec + 's)';
    showStatus('kv', 'done', msg);
  } else {
    var summary = [];
    if (noExpiryVaults) summary.push(noExpiryVaults + ' with no-expiry secrets');
    if (expiredVaults)  summary.push(expiredVaults + ' with expired');
    var tail = summary.length ? ' (' + summary.join(', ') + ')' : '';
    msg = '✓ Enumerated ' + vaults.length + ' vault(s)' + tail + ' — ' + elapsedSec + 's';
    showStatus('kv', 'done', msg);
  }

  // Vaults table - sort by severity (high->low) then alpha on name.
  var sortedVaults = sortBySeverity(vaults, kvVaultSev, 'name');
  var tbody = document.getElementById('kvVaultsBody');
  if (sortedVaults.length === 0) {
    tbody.innerHTML = '<tr class="empty-row"><td colspan="8" class="dim" style="text-align:center;padding:24px">No vaults found.</td></tr>';
  } else {
    tbody.innerHTML = sortedVaults.map(function(v) {
      var sev = kvVaultSev(v);
      var rowCls = entraRowCls(sev);
      var sn = (v.secrets || []).length;
      var cn = (v.certs   || []).length;
      var sd = v.enableSoftDelete;
      var pp = v.enablePurgeProtection;
      return '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') +
        ' data-row-id="' + esc(v.name || '') + '" data-cat="kv"' +
        ' data-kv-vault="' + esc(v.name || '') + '">' +
        '<td><b>' + esc(v.name || '') + '</b></td>' +
        '<td class="dim">' + fmt(v.resourceGroup) + '</td>' +
        '<td class="dim">' + fmt(v.location) + '</td>' +
        '<td>' + kvBoolBadge(sd) + '</td>' +
        '<td>' + kvBoolBadge(pp) + '</td>' +
        '<td class="dim">' + sn + '</td>' +
        '<td class="dim">' + cn + '</td>' +
        '<td>' + kvSevBadge(sev) + '</td>' +
        '</tr>';
    }).join('');
  }
  document.getElementById('kvVaultsCard').style.display = '';
  document.getElementById('kvVaultsCount').textContent = vaults.length;
  document.getElementById('kvBreadcrumb').textContent =
    vaults.length + ' vault(s) enumerated. Click a row to view its secrets and certificates.';
  // Persist successful KV enum — survives reload + token switch.
  try { window.SECTION_CACHES && window.SECTION_CACHES.kv.persist(); } catch (_) {}
}

// Click-to-drill scoped to #sec-kv. The shared #sec-entra delegated
// click handler is scoped to that section, so Key Vault needs its own.
// Clicking a vault row swaps the active drill-down + selection state.
document.addEventListener('click', function(e) {
  var tr = e.target.closest('#sec-kv tr[data-row-id][data-cat="kv"]');
  if (!tr) return;
  if (e.target.closest('button, a, [onclick]')) return;
  var name = tr.getAttribute('data-kv-vault') || tr.getAttribute('data-row-id');
  if (!name) return;

  if (gKVActiveVault === name) {
    gKVActiveVault = null;
    document.querySelectorAll('#sec-kv tr.kv-row-selected').forEach(function(r) {
      r.classList.remove('kv-row-selected');
    });
    document.getElementById('kvSecretsCard').style.display = 'none';
    document.getElementById('kvCertsCard').style.display = 'none';
    return;
  }
  gKVActiveVault = name;
  document.querySelectorAll('#sec-kv tr.kv-row-selected').forEach(function(r) {
    r.classList.remove('kv-row-selected');
  });
  tr.classList.add('kv-row-selected');
  renderKVVaultDrillDown(name);
});

function renderKVVaultDrillDown(vaultName) {
  var v = gKVData.find(function(x) { return x.name === vaultName; });
  if (!v) return;

  // Secrets table.
  var sBody = document.getElementById('kvSecretsBody');
  var secrets = (v.secrets || []).slice().sort(function(a, b) {
    var as = ENTRA_SEV_ORDER[kvSecretSev(a)];
    var bs = ENTRA_SEV_ORDER[kvSecretSev(b)];
    if (as !== bs) return as - bs;
    return String(a.name || '').toLowerCase().localeCompare(String(b.name || '').toLowerCase());
  });
  if (secrets.length === 0) {
    sBody.innerHTML = '<tr class="empty-row"><td colspan="5" class="dim" style="text-align:center;padding:18px">' +
      esc(v.secretsError ? v.secretsError : 'No secrets in this vault.') + '</td></tr>';
  } else {
    sBody.innerHTML = secrets.map(function(s) {
      var sev = kvSecretSev(s);
      var rowCls = entraRowCls(sev);
      var ct = s.contentType || '—';
      var expCell = s.error
        ? '<span class="entra-badge entra-badge-warn">ERROR</span>'
        : (s.exp === 0
            ? '<span class="entra-badge entra-badge-danger">NO EXPIRY</span>'
            : esc(s.expDisplay || ''));
      return '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') + '>' +
        '<td><b>' + esc(s.name || '') + '</b></td>' +
        '<td>' + kvBoolBadge(s.enabled) + '</td>' +
        '<td>' + expCell + '</td>' +
        '<td class="dim">' + esc(ct) + '</td>' +
        '<td>' + kvSevBadge(sev) + '</td>' +
        '</tr>';
    }).join('');
  }
  document.getElementById('kvSecretsCount').textContent = secrets.length;
  document.getElementById('kvSecretsTitle').textContent = 'Secrets — ' + vaultName;
  document.getElementById('kvSecretsCard').style.display = '';

  // Certificates table.
  var cBody = document.getElementById('kvCertsBody');
  var certs = (v.certs || []).slice().sort(function(a, b) {
    return String(a.name || '').toLowerCase().localeCompare(String(b.name || '').toLowerCase());
  });
  if (certs.length === 0) {
    cBody.innerHTML = '<tr class="empty-row"><td colspan="5" class="dim" style="text-align:center;padding:18px">' +
      esc(v.certsError ? v.certsError : 'No certificates in this vault.') + '</td></tr>';
  } else {
    cBody.innerHTML = certs.map(function(c) {
      var ct = c.contentType || '—';
      var thumb = (c.thumbprint || '');
      if (thumb.length > 16) thumb = thumb.slice(0, 8) + '…' + thumb.slice(-8);
      return '<tr>' +
        '<td><b>' + esc(c.name || '') + '</b></td>' +
        '<td class="mono dim" title="' + esc(c.thumbprint || '') + '">' + esc(thumb) + '</td>' +
        '<td class="dim">' + esc(c.nbfDisplay || '') + '</td>' +
        '<td class="dim">' + esc(c.expDisplay || '') + '</td>' +
        '<td class="dim">' + esc(ct) + '</td>' +
        '</tr>';
    }).join('');
  }
  document.getElementById('kvCertsCount').textContent = certs.length;
  document.getElementById('kvCertsTitle').textContent = 'Certificates — ' + vaultName;
  document.getElementById('kvCertsCard').style.display = '';

  document.getElementById('kvSecretsCard').scrollIntoView({behavior:'smooth', block:'nearest'});
}

/* ══ STORAGE RECON ══ */
/* STORAGE RECON */
(function initStorage() {
  /* Inline 3-level table (Accounts -> Containers -> Blobs), Entra-shape:
     - severity buckets via storageSev (defined below the IIFE)
     - click-to-detail on account rows via the scoped delegated handler
     - per-tab JSON/CSV export wired through ENTRA_DATA_ACCESSORS
     - findings push to gFindings['Storage'] for Most Interesting roll-up
     The log box is demoted to a collapsible <details> below the table
     but still streams from the same /storage-run SSE for verbose feedback. */
  var logEl    = document.getElementById('storageLog');
  var logMeta  = document.getElementById('storageLogMeta');
  var runBtn   = document.getElementById('storageRunBtn');
  var clearBtn = document.getElementById('storageClearBtn');
  var lineCount = 0;
  var activeES  = null;
  var startTime = null;
  var timerIv   = null;

  function classifyLine(t) {
    if (t.startsWith('[+]'))                            return 'line-ok';
    if (t.startsWith('[-]'))                            return 'line-fail';
    if (t.startsWith('[!]'))                            return 'line-warn';
    if (t.startsWith('[*]'))                            return 'line-info';
    if (t.startsWith('###') || t.startsWith('# '))     return 'line-banner';
    if (t.startsWith('===') || t.startsWith('   ===')) return 'line-sep';
    return 'line-plain';
  }

  function appendLine(text) {
    if (window.handleTokenMinted && window.handleTokenMinted(text)) return;
    lineCount++;
    var span = document.createElement('span');
    span.className   = 'line ' + classifyLine(text);
    span.textContent = text;
    logEl.appendChild(span);
    logEl.appendChild(document.createTextNode('\n'));
    logEl.scrollTop = logEl.scrollHeight;
    logMeta.textContent = lineCount + ' lines';
  }

  if (clearBtn) {
    clearBtn.addEventListener('click', function() {
      logEl.textContent = '';
      lineCount = 0;
      logMeta.textContent = '';
    });
  }

  function setBreadcrumb(html) {
    var el = document.getElementById('storageBreadcrumb');
    if (el) el.innerHTML = html;
  }

  function renderAccountsTable() {
    var rows = sortBySeverity(gStorageData, storageSev, 'name');
    var tbody = document.getElementById('storageAccountsBody');
    if (!tbody) return;
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="dim" style="padding:18px;text-align:center;font-style:italic">No storage accounts returned.</td></tr>';
      document.getElementById('storageAccountsCard').style.display = '';
      return;
    }
    var html = '';
    rows.forEach(function(a) {
      var sev = storageSev(a);
      var rowCls = entraRowCls(sev);
      var props = a.properties || {};
      var pubAcct = props.allowBlobPublicAccess === true;
      var httpsOnly = props.supportsHttpsTrafficOnly;
      var pubBadge = pubAcct
        ? '<span class="entra-badge entra-badge-danger">Public</span>'
        : '<span class="entra-badge entra-badge-ok">Private</span>';
      var httpsBadge = httpsOnly === false
        ? '<span class="entra-badge entra-badge-warn">Off</span>'
        : '<span class="entra-badge entra-badge-ok">On</span>';
      var containers = gStorageContainersByAccount[a.name];
      var containersCell = containers
        ? '<span class="entra-badge entra-badge-accent">' + containers.length + '</span>'
        : '<button class="btn-ghost btn-sm" onclick="storageBrowse(\'' + esc(a.name) + '\')" title="Load containers">Browse</button>';
      html += '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') +
        ' data-row-id="' + esc(a.id || a.name) + '" data-cat="storage">' +
        '<td class="mono"><b>' + esc(a.name) + '</b></td>' +
        '<td class="dim">' + esc(a.resourceGroup || '') + '</td>' +
        '<td class="dim">' + esc(a.location || '') + '</td>' +
        '<td class="dim">' + esc(a.kind || '') + '</td>' +
        '<td>' + pubBadge + '</td>' +
        '<td>' + httpsBadge + '</td>' +
        '<td>' + containersCell + '</td>' +
        '<td>' + storageBadge(sev) + '</td>' +
      '</tr>';
    });
    tbody.innerHTML = html;
    var countEl = document.getElementById('storageAccountsCount');
    if (countEl) countEl.textContent = String(rows.length);
    document.getElementById('storageAccountsCard').style.display = '';
  }

  function pushStorageFindings(a) {
    var name = a.name || '';
    var props = a.properties || {};
    var pubAcct = props.allowBlobPublicAccess === true;
    var containers = gStorageContainersByAccount[name] || [];
    var publicContainers = containers.filter(function(c) {
      var pa = c && c.properties && c.properties.publicAccess;
      return pa && pa !== 'None' && pa !== '';
    });
    // Drop any prior finding for this account before re-pushing.
    if (gFindings['Storage']) {
      gFindings['Storage'] = gFindings['Storage'].filter(function(f) { return f.name !== name; });
    }
    if (pubAcct && publicContainers.length) {
      pushFinding('Storage', 'critical', name,
        'Public blob access enabled and ' + publicContainers.length +
        ' container(s) are publicly readable: ' + publicContainers.map(function(c) { return c.name; }).slice(0, 4).join(', '),
        { resourceGroup: a.resourceGroup, location: a.location, kind: a.kind });
    } else if (pubAcct) {
      pushFinding('Storage', 'high', name,
        'Account-level public blob access enabled — any container can opt into anonymous reads',
        { resourceGroup: a.resourceGroup, location: a.location, kind: a.kind });
    } else if (props.supportsHttpsTrafficOnly === false) {
      pushFinding('Storage', 'medium', name,
        'HTTPS-only transport not enforced — credentials and tokens transit in cleartext',
        { resourceGroup: a.resourceGroup, location: a.location, kind: a.kind });
    }
  }

  // Container drill-down (lazy-loaded on Browse click).
  window.storageBrowse = async function(accountName) {
    var tokenId = window.azpToken.getActiveId();
    if (!tokenId) { toast('No active token.', 'warn'); return; }
    var acct = (gStorageData || []).find(function(a) { return a.name === accountName; });
    if (!acct) return;
    var card  = document.getElementById('storageContainersCard');
    var title = document.getElementById('storageContainersTitle');
    var count = document.getElementById('storageContainersCount');
    var body  = document.getElementById('storageContainersBody');
    title.textContent = 'Containers — ' + accountName;
    body.innerHTML = '<tr><td colspan="5" class="dim" style="padding:18px;text-align:center"><span class="spinner" style="display:inline-block;vertical-align:middle;margin-right:8px"></span>Loading containers…</td></tr>';
    card.style.display = '';
    document.getElementById('storageBlobsCard').style.display = 'none';
    setBreadcrumb('<a href="#" onclick="storageBackToAccounts();return false">Storage Accounts</a> <span class="dim">›</span> <strong>' + esc(accountName) + '</strong>');
    try {
      var resp = await fetch('/api/blob/containers', {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({
          tokenId: tokenId,
          accountName: accountName,
          resourceGroup: acct.resourceGroup,
          subscriptionId: acct.subscriptionId,
        }),
      });
      var data = await resp.json();
      if (data && data.error) throw new Error(data.error);
      var containers = Array.isArray(data) ? data : [];
      gStorageContainersByAccount[accountName] = containers;
      count.textContent = String(containers.length);
      if (!containers.length) {
        body.innerHTML = '<tr><td colspan="5" class="dim" style="padding:18px;text-align:center;font-style:italic">No containers in this account.</td></tr>';
      } else {
        body.innerHTML = containers.map(function(c) {
          var pa = (c.properties && c.properties.publicAccess) || '';
          var isPublic = pa && pa !== 'None' && pa !== '';
          var pubBadge = isPublic
            ? '<span class="entra-badge entra-badge-danger">' + esc(pa) + '</span>'
            : '<span class="entra-badge entra-badge-ok">None</span>';
          var lm = (c.properties && c.properties.lastModifiedTime) || '';
          var blobsCache = gStorageBlobsByKey[accountName + '/' + c.name];
          var blobsCell = blobsCache
            ? '<span class="entra-badge entra-badge-accent">' + blobsCache.length + '</span>'
            : '<span class="dim small">—</span>';
          return '<tr' + (isPublic ? ' class="entra-high"' : '') + '>' +
            '<td class="mono"><b>' + esc(c.name) + '</b></td>' +
            '<td>' + pubBadge + '</td>' +
            '<td class="dim">' + (lm ? esc(lm) : '<span class="dim small">—</span>') + '</td>' +
            '<td>' + blobsCell + '</td>' +
            '<td><button class="btn-ghost btn-sm" onclick="storageBrowseBlobs(\'' + esc(accountName) + '\',\'' + esc(c.name) + '\')">Browse</button></td>' +
          '</tr>';
        }).join('');
      }
      // Containers loaded -> re-render accounts so severity can promote to critical.
      renderAccountsTable();
      pushStorageFindings(acct);
      try { renderInteresting(); } catch(_) {}
    } catch(e) {
      body.innerHTML = '<tr><td colspan="5" class="dim" style="padding:18px;text-align:center;color:var(--danger,#cf3737)">Failed: ' + esc(e.message) + '</td></tr>';
    }
  };

  // Current blob-browser position. Source of truth for the table + the
  // viewer + the breadcrumb + the search filter so each of those four
  // sites doesn't have to thread state through function args.
  var gStorageBrowse = {
    account: null,
    container: null,
    prefix: '',
    blobs: [],
    folders: [],
    filter: '',
  };

  function shortStorageName(fullName, prefix) {
    if (prefix && fullName && fullName.indexOf(prefix) === 0) return fullName.substring(prefix.length);
    return fullName || '';
  }

  function setStorageBlobBreadcrumb() {
    var parts = ['<a href="#" onclick="storageBackToAccounts();return false">Storage Accounts</a>'];
    parts.push(' <span class="dim">›</span> <a href="#" onclick="storageBrowse(\'' + esc(gStorageBrowse.account) + '\');return false">' + esc(gStorageBrowse.account) + '</a>');
    parts.push(' <span class="dim">›</span> <a href="#" onclick="storageBrowseBlobs(\'' + esc(gStorageBrowse.account) + '\',\'' + esc(gStorageBrowse.container) + '\');return false">' + esc(gStorageBrowse.container) + '</a>');
    if (gStorageBrowse.prefix) {
      var segments = gStorageBrowse.prefix.replace(/\/$/, '').split('/');
      for (var i = 0; i < segments.length; i++) {
        var partial = segments.slice(0, i + 1).join('/') + '/';
        if (i < segments.length - 1) {
          parts.push(' <span class="dim">›</span> <a href="#" onclick="storageBrowseFolder(\'' + esc(partial) + '\');return false">' + esc(segments[i]) + '</a>');
        } else {
          parts.push(' <span class="dim">›</span> <strong>' + esc(segments[i]) + '</strong>');
        }
      }
    }
    setBreadcrumb(parts.join(''));
  }

  // Blob drill-down. Loads /api/blob/list for (account, container, prefix)
  // and lays out virtual folders + real blobs in the same table, with the
  // sensitive-data findings count + a View / Get action column. Severity
  // sort floats blobs with known secrets to the top so the operator can
  // act on them without paging.
  window.storageBrowseBlobs = async function(accountName, containerName, prefix) {
    prefix = prefix || '';
    var tokenId = window.azpToken.getActiveId();
    if (!tokenId) { toast('No active token.', 'warn'); return; }
    gStorageBrowse.account = accountName;
    gStorageBrowse.container = containerName;
    gStorageBrowse.prefix = prefix;
    gStorageBrowse.filter = '';
    var searchEl = document.getElementById('storageBlobSearch');
    if (searchEl) searchEl.value = '';
    var card  = document.getElementById('storageBlobsCard');
    var title = document.getElementById('storageBlobsTitle');
    var body  = document.getElementById('storageBlobsBody');
    title.textContent = 'Blobs — ' + accountName + ' / ' + containerName + (prefix ? ' / ' + prefix : '');
    body.innerHTML = '<tr><td colspan="6" class="dim" style="padding:18px;text-align:center"><span class="spinner" style="display:inline-block;vertical-align:middle;margin-right:8px"></span>Loading blobs…</td></tr>';
    card.style.display = '';
    var viewCard = document.getElementById('storageViewCard');
    if (viewCard) viewCard.style.display = 'none';
    setStorageBlobBreadcrumb();
    try {
      var resp = await fetch('/api/blob/list', {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({
          tokenId: tokenId,
          accountName: accountName,
          containerName: containerName,
          prefix: prefix,
        }),
      });
      var data = await resp.json();
      if (data && data.error) throw new Error(data.error);
      var blobs   = (data && data.blobs)    || [];
      var folders = (data && data.prefixes) || [];
      // Re-attach any previously-scanned findings so the SECRETS badge
      // survives re-navigation without forcing the operator to re-view.
      blobs.forEach(function(b) {
        var k = blobFindingKey(accountName, containerName, b.Name || b.name);
        b.findings = gBlobFindings[k] || null;
      });
      gStorageBrowse.blobs   = blobs;
      gStorageBrowse.folders = folders;
      gStorageBlobsByKey[accountName + '/' + containerName + (prefix ? '/' + prefix : '')] = blobs;
      renderStorageBlobTable();
    } catch(e) {
      body.innerHTML = '<tr><td colspan="6" class="dim" style="padding:18px;text-align:center;color:var(--danger,#cf3737)">Failed: ' + esc(e.message) + '</td></tr>';
    }
  };

  // Folder drill — same account + container, deeper prefix.
  window.storageBrowseFolder = function(prefix) {
    window.storageBrowseBlobs(gStorageBrowse.account, gStorageBrowse.container, prefix);
  };

  function renderStorageBlobTable() {
    var body  = document.getElementById('storageBlobsBody');
    var count = document.getElementById('storageBlobsCount');
    var rows  = [];
    var total = 0;
    var lc    = (gStorageBrowse.filter || '').toLowerCase();
    var prefix    = gStorageBrowse.prefix;
    var account   = gStorageBrowse.account;
    var container = gStorageBrowse.container;
    var tokenId   = window.azpToken.getActiveId();

    (gStorageBrowse.folders || []).forEach(function(p) {
      var pName = (p && (p.Name || p.name)) || '';
      var label = shortStorageName(pName, prefix);
      if (lc && label.toLowerCase().indexOf(lc) === -1) return;
      total++;
      rows.push('<tr>' +
        '<td><a href="#" onclick="storageBrowseFolder(\'' + esc(pName).replace(/\'/g, '\\\'') + '\');return false" style="text-decoration:none;font-weight:600;">' + esc(label) + '/</a></td>' +
        '<td class="dim">—</td>' +
        '<td class="dim">Folder</td>' +
        '<td class="dim">—</td>' +
        '<td class="dim">—</td>' +
        '<td class="dim">—</td>' +
      '</tr>');
    });

    var sortedBlobs = sortBySeverity(gStorageBrowse.blobs.slice(), storageBlobSev, 'Name');
    sortedBlobs.forEach(function(b) {
      var name  = b.Name || b.name || '';
      var label = shortStorageName(name, prefix);
      if (lc && label.toLowerCase().indexOf(lc) === -1) return;
      total++;
      var size = (b.ContentLength != null) ? b.ContentLength : (b.contentLength != null ? b.contentLength : null);
      var ct   = b.ContentType || b.contentType || '';
      var lm   = b.LastModified || b.lastModified || '';
      var sev    = storageBlobSev(b);
      var rowCls = entraRowCls(sev);
      var nFindings = (b.findings || []).length;
      var findingsCell = nFindings > 0
        ? '<span class="entra-badge entra-badge-danger" title="' + esc((b.findings || []).map(function(f){return f.type;}).join(', ')) + '">' + nFindings + ' SECRET' + (nFindings === 1 ? '' : 'S') + '</span>'
        : '<span class="dim small">—</span>';
      var dlUrl = '/api/blob/download?tokenId=' + encodeURIComponent(tokenId) +
                  '&account=' + encodeURIComponent(account) +
                  '&container=' + encodeURIComponent(container) +
                  '&blob=' + encodeURIComponent(name);
      var nameCell = '<b>' + esc(label) + '</b>';
      if (nFindings > 0) {
        nameCell += ' <span class="entra-badge entra-badge-danger" title="' + esc((b.findings || []).map(function(f){return f.type;}).join(', ')) + '">SECRETS</span>';
      }
      rows.push('<tr' + (rowCls ? ' class="' + rowCls + '"' : '') + ' title="' + esc(name) + '">' +
        '<td>' + nameCell + '</td>' +
        '<td class="dim">' + (size != null ? esc(fmtSize(size)) : '<span class="dim small">—</span>') + '</td>' +
        '<td class="dim">' + (ct ? esc(ct) : '<span class="dim small">—</span>') + '</td>' +
        '<td class="dim">' + (lm ? fmtDate(lm) : '<span class="dim small">—</span>') + '</td>' +
        '<td>' + findingsCell + '</td>' +
        '<td>' +
          '<button class="btn-ghost btn-sm" onclick="storageViewBlob(\'' + esc(name).replace(/\'/g, '\\\'') + '\')" title="View + scan">View</button> ' +
          '<a class="btn-ghost btn-sm" href="' + esc(dlUrl) + '" style="text-decoration:none;" title="Download">Get</a>' +
        '</td>' +
      '</tr>');
    });

    if (rows.length === 0) {
      body.innerHTML = '<tr><td colspan="6" class="dim" style="padding:18px;text-align:center;font-style:italic">' + (gStorageBrowse.filter ? 'No matches for filter.' : 'No blobs at this path.') + '</td></tr>';
    } else {
      body.innerHTML = rows.join('');
    }
    count.textContent = String(total);
  }

  // View the contents of a blob + run the sensitive-data scan against
  // them. Findings cache survives the navigation so the SECRETS chip
  // persists across folder hops and search filters.
  window.storageViewBlob = async function(blobName) {
    var tokenId = window.azpToken.getActiveId();
    if (!tokenId) { toast('No active token.', 'warn'); return; }
    var b = gStorageBrowse.blobs.find(function(x) { return (x.Name || x.name) === blobName; });
    if (!b) return;
    document.getElementById('storageViewTitle').textContent = shortStorageName(blobName, gStorageBrowse.prefix);
    document.getElementById('storageViewLoading').style.display = '';
    document.getElementById('storageViewContent').textContent = '';
    document.getElementById('storageViewMeta').textContent = '';
    var fEl = document.getElementById('storageViewFindings');
    fEl.style.display = 'none';
    fEl.innerHTML = '';
    document.getElementById('storageViewCard').style.display = '';
    try {
      var resp = await fetch('/api/blob/view', {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({
          tokenId: tokenId,
          accountName: gStorageBrowse.account,
          containerName: gStorageBrowse.container,
          blobName: blobName,
        }),
      });
      if (!resp.ok) throw new Error('HTTP ' + resp.status + ' — ' + (await resp.text() || 'no body'));
      var data = await resp.json();
      if (data && data.error) throw new Error(data.error);
      if (data == null) data = {};
      var meta = fmtSize(data.size != null ? data.size : 0) + '  •  ' + (data.contentType || 'unknown');
      if (data.truncated) meta += '  •  (truncated to 1 MB)';
      document.getElementById('storageViewMeta').textContent = meta;
      document.getElementById('storageViewContent').textContent = data.content || '';
      var findings = scanForSensitiveData(data.content || '');
      var key = blobFindingKey(gStorageBrowse.account, gStorageBrowse.container, blobName);
      gBlobFindings[key] = findings;
      b.findings = findings;
      if (findings.length) {
        var fHtml = '<span class="entra-badge entra-badge-danger">' + findings.length + ' SENSITIVE FINDING' + (findings.length === 1 ? '' : 'S') + '</span> ';
        fHtml += findings.slice(0, 8).map(function(f) {
          return '<span class="entra-badge entra-badge-warn" title="' + esc(f.context) + '">' + esc(f.type) + '</span>';
        }).join(' ');
        if (findings.length > 8) fHtml += ' <span class="dim small">+' + (findings.length - 8) + ' more</span>';
        fEl.innerHTML = fHtml;
        fEl.style.display = 'block';
      }
      renderStorageBlobTable();
    } catch(e) {
      document.getElementById('storageViewContent').textContent = 'Error: ' + e.message;
    }
    document.getElementById('storageViewLoading').style.display = 'none';
  };

  window.storageBackToAccounts = function() {
    document.getElementById('storageContainersCard').style.display = 'none';
    document.getElementById('storageBlobsCard').style.display = 'none';
    var v = document.getElementById('storageViewCard');
    if (v) v.style.display = 'none';
    setBreadcrumb('Showing all accounts.');
  };

  (function() {
    var searchEl = document.getElementById('storageBlobSearch');
    if (searchEl) {
      searchEl.addEventListener('input', function() {
        gStorageBrowse.filter = this.value;
        renderStorageBlobTable();
      });
    }
    var closeEl = document.getElementById('storageViewClose');
    if (closeEl) {
      closeEl.addEventListener('click', function() {
        document.getElementById('storageViewCard').style.display = 'none';
      });
    }
  })();

  // Scoped click-to-detail handler (mirrors the #sec-entra one).
  // The global handler only matches #sec-entra rows, so we wire an
  // analogous handler scoped to #sec-storage's account tbody.
  document.addEventListener('click', function(e) {
    var tr = e.target.closest('#sec-storage #storageAccountsBody tr[data-row-id]');
    if (!tr) return;
    if (e.target.closest('button, a, [onclick]')) return;
    var rowId = tr.dataset.rowId;
    var cat = tr.dataset.cat;
    var tbody = tr.parentElement;
    var key = cat + ':' + rowId;
    tbody.querySelectorAll('tr.entra-detail-row').forEach(function(d) { d.remove(); });
    tbody.querySelectorAll('tr.entra-row-selected').forEach(function(r) { r.classList.remove('entra-row-selected'); });
    if (window.__storageExpandedKey === key) { window.__storageExpandedKey = null; return; }
    window.__storageExpandedKey = key;
    tr.classList.add('entra-row-selected');
    var html = entraDetailFor(cat, rowId);
    if (!html) { window.__storageExpandedKey = null; tr.classList.remove('entra-row-selected'); return; }
    var detailTr = document.createElement('tr');
    detailTr.className = 'entra-detail-row';
    var td = document.createElement('td');
    td.colSpan = tr.children.length;
    td.innerHTML = html;
    detailTr.appendChild(td);
    tr.after(detailTr);
  });

  // Form submit: fetch accounts (for the inline table) and fire the
  // existing /storage-run SSE in parallel (the log box still streams).
  document.getElementById('storageForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    var tokenId            = window.azpToken.getActiveId();
    var storageAccountName = document.getElementById('storageAccountName').value.trim();
    // Output path is fixed server-side now (./loot/storage); the input is gone.
    var outputPath = '';
    var listBlobs          = document.getElementById('storageListBlobs').checked;

    if (!tokenId) {
      showStatus('storage', 'error', '✗ No active token — set one on the Tokens page.');
      return;
    }
    if (activeES) { activeES.close(); activeES = null; }

    runBtn.disabled     = true;
    logEl.textContent   = '';
    lineCount = 0;
    logMeta.textContent = '';
    startTime = Date.now();
    clearInterval(timerIv);

    // No pre-clear of gStorageData / containers / blobs / findings
    // here. If the run fails before the accounts fetch + renderAccounts
    // Table land, the previous successful run's table stays visible.
    // The success branch below replaces gStorageData wholesale and
    // re-pushes findings; the click does not need to wipe state.
    document.getElementById('storageContainersCard').style.display = 'none';
    document.getElementById('storageBlobsCard').style.display = 'none';
    showStatus('storage', 'running', 'Enumerating storage accounts via ARM…');

    // (a) Fetch accounts directly for the inline table.
    var accountsP = (async function() {
      var resp = await fetch('/api/blob/accounts', {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({ tokenId: tokenId }),
      });
      var data = await resp.json();
      if (data && data.error) throw new Error(data.error);
      var all = Array.isArray(data) ? data : [];
      if (storageAccountName) {
        all = all.filter(function(a) { return a.name === storageAccountName; });
      }
      // Now that the new accounts have actually landed, replace the
      // previous run's in-memory state and rebuild findings from scratch.
      gStorageData = all;
      gStorageContainersByAccount = {};
      gStorageBlobsByKey = {};
      if (gFindings['Storage']) delete gFindings['Storage'];
      renderAccountsTable();
      all.forEach(pushStorageFindings);
      try { renderInteresting(); } catch(_) {}
      // Persist the successful storage enum.
      try { window.SECTION_CACHES && window.SECTION_CACHES.storage.persist(); } catch (_) {}
      var pub      = all.filter(function(a) { return a.properties && a.properties.allowBlobPublicAccess === true; }).length;
      var insecure = all.filter(function(a) { return a.properties && a.properties.supportsHttpsTrafficOnly === false; }).length;
      var bits = [];
      if (pub)      bits.push(pub + ' with public blob access');
      if (insecure) bits.push(insecure + ' without HTTPS-only');
      var narrative = '✓ Enumerated ' + all.length + ' account' + (all.length !== 1 ? 's' : '') +
        (bits.length ? ' (' + bits.join(', ') + ')' : '');
      showStatus('storage', 'done', narrative);
      setBreadcrumb(all.length
        ? 'Showing ' + all.length + ' account' + (all.length !== 1 ? 's' : '') + '. Click a row for details, Browse for containers.'
        : 'No accounts returned.');
      return all;
    })();

    // (b) Fire the existing /storage-run SSE so the streaming log still works.
    var logP = (async function() {
      timerIv = setInterval(function() {
        var s = ((Date.now() - startTime)/1000).toFixed(0);
        var el = document.getElementById('storageStatusText');
        if (el && el.textContent.indexOf('Enumerating') === 0) {
          el.textContent = 'Enumerating storage accounts via ARM… (' + s + 's)';
        }
      }, 1000);
      var resp = await fetch('/storage-run', {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({tokenId: tokenId, storageAccountName: storageAccountName, outputPath: outputPath, listBlobs: listBlobs}),
      });
      if (!resp.ok) {
        appendLine('[-] Server error: ' + await resp.text());
        return;
      }
      var data = await resp.json();
      return new Promise(function(resolve) {
        activeES = new EventSource('/storage-stream/' + data.id);
        activeES.onmessage = function(ev) {
          try { appendLine(JSON.parse(ev.data)); } catch(_) { appendLine(ev.data); }
        };
        activeES.addEventListener('done', function() {
          if (activeES) { activeES.close(); activeES = null; }
          resolve();
        });
        activeES.onerror = function() {
          if (activeES) { activeES.close(); activeES = null; }
          resolve();
        };
      });
    })();

    try {
      await Promise.allSettled([accountsP, logP]);
    } catch(err) {
      appendLine('[-] ' + err.message);
      showStatus('storage', 'error', '✗ ' + err.message);
    } finally {
      clearInterval(timerIv);
      runBtn.disabled = false;
    }
  });
})();

// gStorageData + helpers — hoisted to module scope so the
// ENTRA_DATA_ACCESSORS entry + entraDetailFor branch can see them.
var gStorageData = [];
var gStorageContainersByAccount = {};
var gStorageBlobsByKey = {};

function storageSev(a) {
  if (!a || !a.properties) return 'none';
  var pubAccount = a.properties.allowBlobPublicAccess === true;
  var httpsOnly = a.properties.supportsHttpsTrafficOnly;
  var containers = gStorageContainersByAccount[a.name] || null;
  var hasPublicContainer = containers && containers.some(function(c) {
    var pa = c && c.properties && c.properties.publicAccess;
    return pa && pa !== 'None' && pa !== '';
  });
  if (pubAccount && hasPublicContainer) return 'critical';
  if (pubAccount)                       return 'high';
  if (httpsOnly === false)              return 'medium'; // insecure TLS setting
  return 'none';
}

function storageBadge(sev) { return sevBadgeUniform(sev); }

/* ════════════════════════════════════════════════════════════════════
   GRAPH SECTIONS — generic runner
   ════════════════════════════════════════════════════════════════════ */
async function runGraphSection(cfg) {
  // cfg: { endpoint, btnId, statusPrefix, bodyId, countId, renderFn }
  // After G3 the per-section buttons are gone; only the master Enumerate
  // All button exists. Tolerate either case + throw on failure so
  // Promise.allSettled in doEnumerateAll sees real settlement state.
  var tokenId = window.azpToken.getActiveId();
  if (!tokenId) {
    showStatus(cfg.statusPrefix, 'error', 'No active token — set one on the Tokens page.');
    throw new Error('no active token');
  }

  var btn = cfg.btnId ? document.getElementById(cfg.btnId) : null;
  if (btn) btn.disabled = true;
  showStatus(cfg.statusPrefix, 'running', 'Enumerating…');

  var rows = [];
  try {
    var r = await fetch(cfg.endpoint, {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({ tokenId: tokenId }),
    });
    if (!r.ok) {
      var msg = await r.text();
      try { msg = JSON.parse(msg).error || msg; } catch(_) {}
      throw new Error(msg);
    }
    var data = await r.json();
    // Most endpoints return a Graph collection (array). Some return a
    // single tenant-scoped document (tenant policy → authorizationPolicy).
    // For object responses, wrap the single doc in a 1-element array so
    // the count + renderFn contract stays consistent — renderFns that
    // expect arrays still see one, renderFns that need the raw object
    // grab rows[0]. Previous logic ate object responses as `[]` which
    // is why Tenant Policy was rendering blank values.
    if (Array.isArray(data)) {
      rows = data;
    } else if (data && typeof data === 'object') {
      rows = [data];
    } else {
      rows = [];
    }
    cfg.renderFn(rows);
    setCount(cfg.statusPrefix, rows.length);
    showStatus(cfg.statusPrefix, 'done', '\u2713 ' + rows.length + ' result' + (rows.length!==1?'s':''));
  } catch(e) {
    showStatus(cfg.statusPrefix, 'error', '\u2717 ' + e.message);
    // Preserve whatever the previous successful run left in the body +
    // summary strip. Only stamp an error placeholder if the body has no
    // prior data at all \u2014 checked via the empty-row class that initial
    // renders use. The summary count is never zeroed on failure, so the
    // overlay bars in Entra (and the count chips in Compute / KV /
    // Storage) keep showing the last good number until another success
    // replaces them.
    var bodyEl = document.getElementById(cfg.bodyId);
    if (bodyEl) {
      var hasData = bodyEl.children.length > 0 && !bodyEl.querySelector('tr.empty-row');
      if (!hasData) {
        bodyEl.innerHTML = emptyRow(10, 'Error: ' + e.message);
      }
    }
    // Surface the failing category + stack to the Dev Log so the operator
    // doesn't have to open DevTools to find which renderFn or DOM lookup
    // blew up \u2014 the fetch monkey-patch only sees the network, not render.
    if (window.devLog) {
      window.devLog.push('err', 'runGraphSection[' + cfg.statusPrefix + '] failed: ' + e.message,
                         (e.stack || '').slice(0, 800));
    }
    if (btn) btn.disabled = false;
    throw e;
  }
  if (btn) btn.disabled = false;
  return rows;
}

/* ════════════════════════════════════════════════════════════════════
   ENTRA RISK / MOST INTERESTING
   ──────────────────────────────────────────────────────────────────
   gFindings is keyed by category so re-running a category replaces its
   findings instead of duplicating them. renderInteresting flattens
   every category into a single sortable table.
   ════════════════════════════════════════════════════════════════════ */
var gFindings = {};

function pushFinding(category, severity, name, why, extra) {
  if (!gFindings[category]) gFindings[category] = [];
  var entry = { severity: severity, name: name, why: why };
  if (extra && typeof extra === 'object') {
    for (var k in extra) if (Object.prototype.hasOwnProperty.call(extra, k)) entry[k] = extra[k];
  }
  gFindings[category].push(entry);
}

function clearFindings(category) {
  delete gFindings[category];
}

var SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
var SEV_BADGE = {
  critical: '<span class="badge badge-red">CRITICAL</span>',
  high:     '<span class="badge badge-yellow">HIGH</span>',
  medium:   '<span class="badge badge-blue">MEDIUM</span>',
  low:      '<span class="badge badge-gray">LOW</span>',
};

// Render order — keeps consistent across runs even when categories
// finish out-of-order in the parallel allSettled.
var INTERESTING_ORDER = ['Users', 'Service Principals', 'Groups', 'Directory Roles', 'Applications', 'Devices', 'Conditional Access'];

// ── Severity buckets (critical/high/medium/low/none) ───────────────────
// Used for both the row tint class AND the default sort. Sort order:
// severity high → low, then alphabetic on display field within each
// bucket. Every Entra tab uses the same five buckets so the visual
// language is identical across views.
var ENTRA_SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, none: 4 };

function entraRowCls(sev) {
  if (sev === 'critical') return 'entra-critical';
  if (sev === 'high')     return 'entra-high';
  if (sev === 'medium')   return 'entra-medium';
  if (sev === 'low')      return 'entra-low';
  return '';
}

// Canonical severity → bubble badge mapping. Every section's sev-to-badge
// helper (kvSevBadge / storageBadge / sevBadge / riskBadgeHTML) delegates
// here so the colour scheme is enforced in one place:
//
//   critical → red    (entra-badge-danger)
//   high     → amber  (entra-badge-warn)
//   medium   → blue   (entra-badge-accent) — collapsed with low into one
//   low      → blue   (entra-badge-accent)   "informational" bucket
//   anything else → dim "NONE" placeholder
//
// Explicit "safe" badges (entra-badge-ok / green) are not produced here —
// those are reserved for confirmed-secure states (HTTPS=On, Private
// container, etc.) and are emitted inline by the renderer that owns the
// boolean.
function sevBadgeUniform(sev) {
  if (sev === 'critical') return '<span class="entra-badge entra-badge-bubble entra-badge-danger">CRITICAL</span>';
  if (sev === 'high')     return '<span class="entra-badge entra-badge-bubble entra-badge-warn">HIGH</span>';
  if (sev === 'medium')   return '<span class="entra-badge entra-badge-bubble entra-badge-accent">MEDIUM</span>';
  if (sev === 'low')      return '<span class="entra-badge entra-badge-bubble entra-badge-accent">LOW</span>';
  return '<span class="entra-badge entra-badge-bubble" style="opacity:.55">NONE</span>';
}

function userSev(u) {
  var roles = (window.rolesByOid && window.rolesByOid[u.id]) || [];
  var tier0 = roles.some(function(r) { return r.tier0; });
  var guest = u.userType === 'Guest';
  var disabled = u.accountEnabled === false;
  // Per the new heuristics: tier-0 holders (any flavor) are critical so
  // they all land at the top of the table together, alpha-sorted.
  if (tier0)                     return 'critical';
  if (guest && roles.length > 0) return 'high';
  if (guest)                     return 'medium';
  if (disabled)                  return 'low';
  return 'none';
}

function spSev(s) {
  var MS_TENANT = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a';
  var enabled = s.accountEnabled !== false;
  var external = s.appOwnerOrganizationId && s.appOwnerOrganizationId !== MS_TENANT;
  var mt = s.signInAudience === 'AzureADMultipleOrgs' || s.signInAudience === 'AzureADandPersonalMicrosoftAccount';
  var riskyReply = (s.replyUrls || []).some(function(u) {
    u = String(u).toLowerCase();
    return u.indexOf('localhost') >= 0 || u.indexOf('*') >= 0 ||
           u.indexOf('.azurewebsites.net') >= 0 ||
           (u.indexOf('http://') === 0 && u.indexOf('http://localhost') !== 0);
  });
  if (!enabled)             return 'low';
  if (riskyReply)           return 'critical';
  if (mt && external)       return 'high';
  if (s.servicePrincipalType === 'Legacy') return 'medium';
  return 'none';
}

function groupSev(g) {
  var ADMIN_RE = /admin|owner|root|global|priv/i;
  var hasAdminName = ADMIN_RE.test(g.displayName || '') || ADMIN_RE.test(g.description || '');
  var isDynamic = Array.isArray(g.groupTypes) && g.groupTypes.indexOf('DynamicMembership') >= 0;
  var isUnified = Array.isArray(g.groupTypes) && g.groupTypes.indexOf('Unified') >= 0;
  var isPublicM365 = isUnified && g.visibility === 'Public';
  if (hasAdminName)              return 'critical';
  if (isDynamic || isPublicM365) return 'high';
  return 'none';
}

function roleSev(r) {
  var tier0 = !!TIER0_ROLE_TEMPLATES[r.roleTemplateId];
  var memberCount = (r.members || []).length;
  if (tier0 && memberCount > 0) return 'critical';
  if (tier0)                    return 'high';
  if (memberCount > 0)          return 'medium';
  return 'none';
}

function deviceSev(d) {
  if (d.isCompliant === false) return 'high';
  if (d.isManaged === false)   return 'low';
  return 'none';
}

function appSev(a) {
  if (a.signInAudience === 'AzureADandPersonalMicrosoftAccount') return 'critical';
  if (a.signInAudience === 'AzureADMultipleOrgs')                return 'high';
  return 'none';
}

function capSev(p) {
  var state = (p.state || '').toLowerCase();
  if (state === 'disabled')    return 'critical';   // CAP that should be on is off
  if (state === 'enabledforreportingbutnotenforced' || state === 'reportonly') return 'high';
  return 'none';
}

// Dangerous Graph delegated scopes — any of these in an OAuth2 grant with
// AllPrincipals consent = critical. List intentionally short + literal so
// it's easy to audit. Substring matching covers the "Application.Read.All",
// "Application.ReadWrite.All", "Application.ReadWrite.OwnedBy" family from
// one entry.
var DANGEROUS_OAUTH_SCOPES = [
  'Directory.ReadWrite.All',
  'Application.ReadWrite',
  'AppRoleAssignment.ReadWrite',
  'RoleManagement.ReadWrite',
  'Group.ReadWrite.All',
  'User.ReadWrite.All',
  'Sites.FullControl',
  'Policy.ReadWrite',
  'DelegatedPermissionGrant.ReadWrite',
];
function oauthGrantSev(g) {
  var scope = g.scope || '';
  var dangerous = DANGEROUS_OAUTH_SCOPES.some(function(s) { return scope.indexOf(s) >= 0; });
  if (!dangerous) return 'none';
  if (g.consentType === 'AllPrincipals') return 'critical'; // tenant-wide → every user has the surface
  return 'high';
}

function adminUnitSev(u) {
  // Dynamic admin units with a membership rule are the high-signal case:
  // a rule attribute compromise pulls members into an admin-scoped unit.
  if (u.membershipType === 'Dynamic') return 'high';
  return 'none';
}

function externalAppSev(s) {
  // Reuse spSev — we just narrow by tenant filter on render. Disabled / risky-
  // reply / external multi-tenant logic is already correct there.
  return spSev(s);
}

// Microsoft Graph dangerous *application* permission IDs. Each maps an app
// permission ID (the GUID in requiredResourceAccess[].resourceAccess[].id
// when resourceAppId = Microsoft Graph) to the human name. Any app
// declaring these has owners/credential-adders that become shadow admins
// the moment the app is granted + consented in the tenant. Kept short
// + auditable; covers the common attack-path-relevant entries.
var GRAPH_APP_ID = '00000003-0000-0000-c000-000000000000';
// Dangerous Graph permission IDs — both *application* (type=Role) and
// *delegated* (type=Scope) variants. mssp-support / SpMailHelper-style
// privilege-escalation apps frequently declare Application.ReadWrite.
// OwnedBy as DELEGATED, not application, so we have to match both. The
// dictionary maps each ID to the human name; type tracking is separate.
var DANGEROUS_APP_PERMS = {
  // Application.ReadWrite.All
  '1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9': 'Application.ReadWrite.All',       // app
  'bdfbf15f-ee85-4955-8675-146e8e5296b5': 'Application.ReadWrite.All',       // delegated
  // Application.ReadWrite.OwnedBy — the classic privesc primitive (add
  // self as owner of high-priv app → rotate creds → become that app).
  '18a4783c-866b-4cc7-a460-3d5e5662c884': 'Application.ReadWrite.OwnedBy',   // app
  'c0b0103b-c053-4b2e-9973-9f3a544ec9b8': 'Application.ReadWrite.OwnedBy',   // delegated
  // AppRoleAssignment.ReadWrite.All — grant any app-perm to any SP.
  '06b708a9-e830-4db3-a914-8e69da51d44f': 'AppRoleAssignment.ReadWrite.All', // app
  '84bccea3-f856-4a8a-967b-dbe0a3d53a64': 'AppRoleAssignment.ReadWrite.All', // delegated
  // Directory.ReadWrite.All — directory mutation.
  '19dbc75e-c2e2-444c-a770-ec69d8559fc7': 'Directory.ReadWrite.All',         // app
  'c5366453-9fb0-48a5-a156-24f0c49a4b84': 'Directory.ReadWrite.All',         // delegated
  // RoleManagement.ReadWrite.Directory — grant directory roles directly.
  '9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8': 'RoleManagement.ReadWrite.Directory', // app
  'd01b97e9-cbc0-49fe-810a-750afd5527a3': 'RoleManagement.ReadWrite.Directory', // delegated
  // Group.ReadWrite.All — group take-over / join-and-inherit.
  '62a82d76-70ea-41e2-9197-370581804d09': 'Group.ReadWrite.All',             // app
  '4e46008b-f24c-477d-8fff-7bb4ec7aafe0': 'Group.ReadWrite.All',             // delegated
  // User.ReadWrite.All — pivot via user object updates.
  '741f803b-c850-494e-b5df-cde7c675a1ca': 'User.ReadWrite.All',              // app
  '204e0828-b5ca-4ad8-b9f3-f32a958e7cc4': 'User.ReadWrite.All',              // delegated
  // Sites.FullControl.All — SharePoint take-over.
  'a82116e5-55eb-4c41-a434-62fe8a61c773': 'Sites.FullControl.All',           // app
  '5a54b8b3-347c-476d-8f8e-42d5c7424d29': 'Sites.FullControl.All',           // delegated
  // Policy.ReadWrite.ConditionalAccess — disable CA policies.
  '01c0a623-fc9b-48e9-b794-0756f8e8f067': 'Policy.ReadWrite.ConditionalAccess', // app
  'ad902697-1014-4ef5-81ef-2b4301988e8c': 'Policy.ReadWrite.ConditionalAccess', // delegated
};

// Collect the dangerous *application*-type permissions on one application.
// Returns array of human names (deduplicated would lose duplicate-grant
// signal — we surface showing "Application.ReadWrite.
// OwnedBy" twice when the app declares it twice, which is itself a flag).
// Cross-cache lookups so OAuth grants / Shadow Admins can render
// "mssp-support" instead of the raw object-id GUID. Falls back to a
// short GUID if the cache hasn't been populated yet (operator opened
// OAuth Grants before Enumerate All finished).
function spNameById(id) {
  if (!id) return '';
  var sp = (gSpsData || []).find(function(s) { return s.id === id; });
  return sp ? (sp.displayName || '') : '';
}
function userNameById(id) {
  if (!id) return '';
  var u = (gUsersData || []).find(function(x) { return x.id === id; });
  if (!u) return '';
  return u.userPrincipalName || u.displayName || '';
}
function principalLabel(id) {
  if (!id) return '';
  return spNameById(id) || userNameById(id);
}
// Render either "DisplayName" + dim short GUID, or just the short GUID if
// no name resolves. Always carries the full GUID in title-text for hover.
function labelOrGuid(id) {
  if (!id) return '<span class="dim">—</span>';
  var name = principalLabel(id);
  var shortG = id.slice(0, 8) + (id.length > 8 ? '…' : '');
  if (name) {
    return '<b>' + esc(name) + '</b>' +
      ' <span class="mono dim small" title="' + esc(id) + '">' + esc(shortG) + '</span>';
  }
  return '<span class="mono dim" title="' + esc(id) + '">' + esc(shortG) + '</span>';
}

function appDangerousPerms(a) {
  var hits = [];
  (a.requiredResourceAccess || []).forEach(function(rra) {
    if (rra.resourceAppId !== GRAPH_APP_ID) return;
    (rra.resourceAccess || []).forEach(function(ra) {
      // Check both 'Role' (application permission, acts without a user)
      // AND 'Scope' (delegated, acts as the consenting user). Both are
      // dangerous when granted to a third-party app — flag both.
      var name = DANGEROUS_APP_PERMS[ra.id];
      if (name) hits.push(name);
    });
  });
  return hits;
}

/* ════════════════════════════════════════════════════════════════════
   ENTRA TAB UTILITIES — click-to-detail, selectable rows, per-tab export.
   Lightweight: one delegated click handler on #sec-entra, one render
   function dispatching by data-cat, one downloader covering JSON + CSV.
   ════════════════════════════════════════════════════════════════════ */
var gGroupsData = [];
var gDevicesData = [];
var gAppsData = [];
var gCapsData = [];
var gLogicAppsData = [];

var ENTRA_DATA_ACCESSORS = {
  users:       function() { return gUsersData || []; },
  sps:         function() { return gSpsData || []; },
  groups:      function() { return gGroupsData || []; },
  roles:       function() { return gRolesData || []; },
  devices:     function() { return gDevicesData || []; },
  applications:function() { return gAppsData || []; },
  caps:        function() { return gCapsData || []; },
  adminunits:  function() { return gAdminUnitsData || []; },
  groupowners: function() { return gGroupOwnersData || []; },
  oauthgrants: function() { return gOAuthGrantsData || []; },
  tenantpolicy:function() { return [gTenantPolicyData].filter(Boolean); },
  logicapps:   function() { return gLogicAppsData || []; },
  storage:     function() { return gStorageData || []; },
  kv:          function() { return gKVData || []; },
  compute:   function() { return gComputeData || []; },
};

window.downloadEntra = function(cat, format) {
  var rows = (ENTRA_DATA_ACCESSORS[cat] || function() { return []; })();
  if (!rows || !rows.length) { toast('Nothing to export for ' + cat, 'warn'); return; }
  var blob, name;
  if (format === 'csv') {
    blob = new Blob([toCSV(rows)], { type: 'text/csv' });
    name = 'azprowl-entra-' + cat + '.csv';
  } else {
    blob = new Blob([JSON.stringify(rows, null, 2)], { type: 'application/json' });
    name = 'azprowl-entra-' + cat + '.json';
  }
  var url = URL.createObjectURL(blob);
  var a = document.createElement('a');
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(function() { URL.revokeObjectURL(url); }, 250);
};

function toCSV(rows) {
  if (!rows.length) return '';
  // Top-level scalar fields only — nested objects/arrays stringify into
  // unreadable CSV. Each row's keys vary, so union them.
  var keys = {};
  rows.forEach(function(r) {
    Object.keys(r || {}).forEach(function(k) {
      var v = r[k];
      if (typeof v !== 'object' || v === null) keys[k] = true;
    });
  });
  keys = Object.keys(keys);
  function escCsv(v) {
    if (v == null) return '';
    v = String(v).replace(/"/g, '""');
    return /[,"\n]/.test(v) ? '"' + v + '"' : v;
  }
  var lines = [keys.join(',')];
  rows.forEach(function(r) {
    lines.push(keys.map(function(k) { return escCsv(r[k]); }).join(','));
  });
  return lines.join('\n');
}

// Click-to-detail: clicking a row reveals an inline expansion below it
// with the row's full data + cross-cache enrichment (roles for users,
// dangerous Graph perms for SPs, owners for groups). Single global
// expansion — click another row to swap, click the same row to collapse.
var __entraExpandedKey = null;

document.addEventListener('click', function(e) {
  // Scoped to Entra + Logic Apps for now — both sections share the same
  // click-to-detail UX. Other tabs that adopt the contract just need to add
  // their own `#sec-<name>` to this selector and an entraDetailFor branch.
  // The nested Logic Apps run-history rows (data-cat="logicappsrun") inside
  // the detail expansion get their own handler defined inside the IIFE.
  var tr = e.target.closest('#sec-entra tr[data-row-id], #sec-logicapps tr[data-row-id][data-cat="logicapps"]');
  if (!tr) return;
  // Don't hijack clicks on action buttons inside the row.
  if (e.target.closest('button, a, .dlog-copy, .copy-code-btn, [onclick]')) return;
  var rowId = tr.dataset.rowId;
  var cat = tr.dataset.cat;
  var tbody = tr.parentElement;
  var key = cat + ':' + rowId;

  // Drop any existing expansion + selection in this tbody.
  tbody.querySelectorAll('tr.entra-detail-row').forEach(function(d) { d.remove(); });
  tbody.querySelectorAll('tr.entra-row-selected').forEach(function(r) { r.classList.remove('entra-row-selected'); });

  if (__entraExpandedKey === key) { __entraExpandedKey = null; return; }

  __entraExpandedKey = key;
  tr.classList.add('entra-row-selected');

  var html = entraDetailFor(cat, rowId);
  if (!html) { __entraExpandedKey = null; tr.classList.remove('entra-row-selected'); return; }

  var detailTr = document.createElement('tr');
  detailTr.className = 'entra-detail-row';
  var td = document.createElement('td');
  td.colSpan = tr.children.length;
  td.innerHTML = html;
  detailTr.appendChild(td);
  tr.after(detailTr);
});

function entraDetailFor(cat, rowId) {
  var data = (ENTRA_DATA_ACCESSORS[cat] || function() { return []; })();
  var row = data.find(function(r) {
    return r && (r.id === rowId || r.appId === rowId || r.groupId === rowId || r.name === rowId);
  });
  if (!row) return null;

  // Logic Apps detail is bespoke — portal chip links + inline lazy-loaded
  // run history table whose rows expand to show sensitive-data findings.
  // Generic key-value dump of an ARM resource is noise; pivot to action.
  if (cat === 'logicapps') return logicAppsDetailHTML(row);
  // Azure Enum has its own detail layout: resource header + per-bucket
  // expandable permission lists. Skip the generic dl which would dump
  // 200-char-truncated CSV of every perm string.
  if (cat === 'compute') {
    var permBlock = function(label, perms, badgeCls) {
      if (!perms || perms.length === 0) return '';
      var open = (label === 'Critical' || label === 'High') ? ' open' : '';
      var pills = perms.map(function(p) {
        return '<span class="entra-badge ' + badgeCls + '">' + esc(p) + '</span>';
      }).join(' ');
      return '<details class="compute-perm-section"' + open + '>' +
        '<summary><span>' + label + '</span><span class="dim small"> (' + perms.length + ')</span></summary>' +
        '<div class="entra-badge-row" style="margin-top:6px">' + pills + '</div>' +
        '</details>';
    };
    var nL = Math.max(0, (row.total || 0) - (row.crit || 0) - (row.high || 0) - (row.med || 0));
    var sev = (typeof window.computeSev === 'function') ? window.computeSev(row) : 'none';
    var sevPill =
      sev === 'critical' ? '<span class="entra-badge entra-badge-danger">Critical</span>' :
      sev === 'high'     ? '<span class="entra-badge entra-badge-warn">High</span>' :
      sev === 'medium'   ? '<span class="entra-badge entra-badge-accent">Medium</span>' :
      sev === 'low'      ? '<span class="entra-badge">Low</span>' : '';
    var azHtml = '<div class="entra-detail-content">';
    azHtml += '<h4>' + esc(row.name || rowId) + '</h4>';
    azHtml += '<dl class="entra-detail-kv">';
    azHtml += '<dt>resource id</dt><dd><code>' + esc(row.id || '') + '</code></dd>';
    azHtml += '<dt>type</dt><dd><code>' + esc(row.type || '') + '</code></dd>';
    azHtml += '<dt>risk</dt><dd>' + sevPill + (row.admin ? ' <span class="entra-badge entra-badge-danger">Admin</span>' : '') + '</dd>';
    azHtml += '<dt>permissions</dt><dd>' + (row.total || 0) + ' total — ' +
      (row.crit || 0) + ' crit / ' + (row.high || 0) + ' high / ' +
      (row.med || 0) + ' med / ' + nL + ' low</dd>';
    azHtml += '</dl>';
    azHtml += permBlock('Critical', row.critPerms, 'entra-badge-danger');
    azHtml += permBlock('High',     row.highPerms, 'entra-badge-warn');
    azHtml += permBlock('Medium',   row.medPerms,  'entra-badge-accent');
    if (nL > 0) {
      // Backend doesn't ship the per-row low perms list on the SSE wire
      // (only the count) — show the count alone instead of an expandable
      // section with no payload.
      azHtml += '<div class="compute-perm-section compute-perm-low">' +
        '<span>Low</span><span class="dim small"> (' + nL + ') — list omitted from wire</span></div>';
    }
    if ((row.total || 0) === 0) {
      azHtml += '<div class="dim small" style="margin-top:8px;font-style:italic">No permissions returned for this resource.</div>';
    }
    azHtml += '</div>';
    return azHtml;
  }

  var html = '<div class="entra-detail-content">';
  html += '<h4>' + esc(row.displayName || row.userPrincipalName || rowId) + '</h4>';

  // Generic key-value rendering of every scalar field, skip empties.
  html += '<dl class="entra-detail-kv">';
  Object.keys(row).forEach(function(k) {
    var v = row[k];
    if (v == null || v === '') return;
    var display;
    if (Array.isArray(v)) display = v.length ? '<code>' + esc(v.slice(0, 8).join(', ') + (v.length > 8 ? '…' : '')) + '</code>' : '<span class="dim">[empty]</span>';
    else if (typeof v === 'object') display = '<code title="' + esc(JSON.stringify(v)) + '">{…}</code>';
    else display = esc(String(v).slice(0, 200));
    html += '<dt>' + esc(k) + '</dt><dd>' + display + '</dd>';
  });
  html += '</dl>';

  // Cross-cache enrichment per category.
  if (cat === 'users') {
    var roles = (window.rolesByOid && window.rolesByOid[row.id]) || [];
    if (roles.length) {
      html += '<div class="entra-detail-meta"><span class="dim">Roles:</span> ' + roles.map(function(r) {
        return '<span class="entra-badge ' + (r.tier0 ? 'entra-badge-danger' : 'entra-badge-warn') + '">' + esc(r.name) + '</span>';
      }).join(' ') + '</div>';
    }
  } else if (cat === 'sps') {
    var dangerous = ((typeof gGraphGrantsData !== 'undefined' && gGraphGrantsData) || [])
      .filter(function(g) { return g.principalId === row.id && DANGEROUS_APP_PERMS[g.appRoleId]; });
    if (dangerous.length) {
      html += '<div class="entra-detail-meta"><span class="dim">Granted dangerous Graph perms:</span> ' + dangerous.map(function(g) {
        return '<span class="entra-badge entra-badge-danger">' + esc(DANGEROUS_APP_PERMS[g.appRoleId]) + '</span>';
      }).join(' ') + '</div>';
    }
  } else if (cat === 'groups') {
    var go = (gGroupOwnersData || []).find(function(x) { return x.groupId === row.id; });
    if (go && go.owners && go.owners.length) {
      html += '<div class="entra-detail-meta"><span class="dim">Owners:</span> ' + go.owners.map(function(o) {
        return '<span class="entra-badge entra-badge-accent">' + esc(o.displayName || o.userPrincipalName || o.id) + '</span>';
      }).join(' ') + '</div>';
    }
  } else if (cat === 'applications') {
    var perms = appDangerousPerms(row);
    if (perms.length) {
      html += '<div class="entra-detail-meta"><span class="dim">Declares dangerous Graph perms:</span> ' + perms.map(function(p) {
        return '<span class="entra-badge entra-badge-danger">' + esc(p) + '</span>';
      }).join(' ') + '</div>';
    }
  } else if (cat === 'kv') {
    // Show secrets + certs with severity badges so the operator can
    // scan dangerous items without clicking into the drill-down card.
    var nowSec = Math.floor(Date.now() / 1000);
    var secrets = (row.secrets || []);
    var certs   = (row.certs   || []);
    if (secrets.length) {
      html += '<div class="entra-detail-meta"><span class="dim">Secrets (' + secrets.length + '):</span> <span class="entra-badge-row">' +
        secrets.slice(0, 24).map(function(s) {
          var sev = (typeof kvSecretSev === 'function') ? kvSecretSev(s) : 'none';
          var dangerName = /password|key|secret|token|pwd|cred/i.test(s.name || '');
          var cls = sev === 'critical' ? 'entra-badge entra-badge-danger'
                  : sev === 'high'     ? 'entra-badge entra-badge-danger'
                  : sev === 'medium'   ? 'entra-badge entra-badge-warn'
                  : 'entra-badge';
          var tip = s.exp === 0 ? 'no expiry' : ('expires ' + (s.expDisplay || ''));
          if (dangerName) tip += ' • name matches dangerous pattern';
          return '<span class="' + cls + '" title="' + esc(tip) + '">' + esc(s.name) + '</span>';
        }).join(' ') +
        (secrets.length > 24 ? '<span class="dim small"> +' + (secrets.length - 24) + '</span>' : '') +
        '</span></div>';
    }
    if (certs.length) {
      html += '<div class="entra-detail-meta"><span class="dim">Certificates (' + certs.length + '):</span> <span class="entra-badge-row">' +
        certs.slice(0, 16).map(function(c) {
          var expCls = (c.exp > 0 && c.exp < nowSec) ? 'entra-badge entra-badge-warn' : 'entra-badge entra-badge-accent';
          var tip = (c.expDisplay ? 'expires ' + c.expDisplay : 'no expiry') +
                    (c.thumbprint ? ' • ' + c.thumbprint : '');
          return '<span class="' + expCls + '" title="' + esc(tip) + '">' + esc(c.name) + '</span>';
        }).join(' ') +
        (certs.length > 16 ? '<span class="dim small"> +' + (certs.length - 16) + '</span>' : '') +
        '</span></div>';
    }
    if (row.vaultUri) {
      html += '<div class="entra-detail-meta"><span class="dim">Vault URI:</span> <code>' + esc(row.vaultUri) + '</code></div>';
    }
  } else if (cat === 'storage') {
    var props = row.properties || {};
    var pubAcct = props.allowBlobPublicAccess === true;
    var httpsOnly = props.supportsHttpsTrafficOnly;
    var flagBadges = [];
    if (pubAcct) flagBadges.push('<span class="entra-badge entra-badge-danger">Public blob access enabled</span>');
    else         flagBadges.push('<span class="entra-badge entra-badge-ok">Public blob access disabled</span>');
    if (httpsOnly === false) flagBadges.push('<span class="entra-badge entra-badge-warn">HTTPS-only off</span>');
    else if (httpsOnly === true) flagBadges.push('<span class="entra-badge entra-badge-ok">HTTPS-only on</span>');
    if (flagBadges.length) {
      html += '<div class="entra-detail-meta"><span class="dim">Security flags:</span> <span class="entra-badge-row">' + flagBadges.join(' ') + '</span></div>';
    }
    var containers = (typeof gStorageContainersByAccount !== 'undefined' && gStorageContainersByAccount[row.name]) || null;
    if (containers && containers.length) {
      var pubContainers = containers.filter(function(c) {
        var pa = c && c.properties && c.properties.publicAccess;
        return pa && pa !== 'None' && pa !== '';
      });
      html += '<div class="entra-detail-meta"><span class="dim">Containers (' + containers.length + ', ' + pubContainers.length + ' public):</span> ' +
        containers.slice(0, 12).map(function(c) {
          var pa = (c.properties && c.properties.publicAccess) || '';
          var isPublic = pa && pa !== 'None' && pa !== '';
          var cls = isPublic ? 'entra-badge entra-badge-danger' : 'entra-badge entra-badge-accent';
          return '<span class="' + cls + '" title="' + esc(pa || 'Private') + '">' + esc(c.name) + '</span>';
        }).join(' ') +
        (containers.length > 12 ? '<span class="dim small"> +' + (containers.length - 12) + '</span>' : '') +
        '</div>';
    } else {
      html += '<div class="entra-detail-meta"><span class="dim">Containers:</span> <em>not loaded — click "Browse" on the row to fetch</em></div>';
    }
    var endpoints = (props.primaryEndpoints && props.primaryEndpoints.blob) || '';
    if (endpoints) {
      html += '<div class="entra-detail-meta"><span class="dim">Blob endpoint:</span> <code>' + esc(endpoints) + '</code></div>';
    }
  }

  html += '</div>';
  return html;
}

/* ════════════════════════════════════════════════════════════════════
   ENTRA PAGE-REFRESH PERSISTENCE
   Page refresh used to nuke every enumeration result — user had to click
   Enumerate All again. Snapshot each fetch-backed tbody's innerHTML +
   the relevant data globals to localStorage, scoped by the active token
   id so switching tokens shows the right cached set.

   Cap and per-key try/catch so a tenant that busts the ~5 MB localStorage
   quota silently degrades to "no cache" instead of throwing.
   ════════════════════════════════════════════════════════════════════ */
var ENTRA_CACHE_VERSION = 1;
function entraCacheKey() {
  var id = window.azpToken && window.azpToken.getActiveId ? window.azpToken.getActiveId() : '';
  return id ? 'azp.entra.v' + ENTRA_CACHE_VERSION + '.' + id : '';
}

// Each tab listed here gets its tbody.innerHTML AND its data global (if
// any) snapshotted. The data global is used by composite views
// (Most Interesting, External Apps, Shadow Admins) — those recompose
// from globals on hydrate rather than from cached HTML.
var ENTRA_CACHE_TABS = [
  { bodyId: 'usersBody',       global: 'gUsersData' },
  { bodyId: 'spsBody',         global: 'gSpsData' },
  { bodyId: 'groupsBody',      global: null },
  { bodyId: 'rolesBody',       global: 'gRolesData' },
  { bodyId: 'devicesBody',     global: null },
  { bodyId: 'appsBody',        global: null },
  { bodyId: 'capsBody',        global: null },
  { bodyId: 'adminunitsBody',  global: 'gAdminUnitsData' },
  { bodyId: 'oauthgrantsBody', global: 'gOAuthGrantsData' },
  { bodyId: 'groupownersBody', global: 'gGroupOwnersData' },
  { bodyId: 'tenantpolicyBody',global: 'gTenantPolicyData' },
];

function persistEntra() {
  var key = entraCacheKey();
  if (!key) return;
  try {
    var snapshot = {
      ts: new Date().toISOString(),
      summaryMeta: (document.getElementById('entraSummaryMeta') || {}).textContent || '',
      summary: {},
      bodies: {},
      data: {},
      findings: gFindings || {},
      rolesByOid: window.rolesByOid || {},
    };
    document.querySelectorAll('#entraSummary .count').forEach(function(el) {
      snapshot.summary[el.getAttribute('data-cat')] = el.textContent;
    });
    ENTRA_CACHE_TABS.forEach(function(t) {
      var el = document.getElementById(t.bodyId);
      if (el) snapshot.bodies[t.bodyId] = el.innerHTML;
      if (t.global && typeof window[t.global] !== 'undefined') {
        snapshot.data[t.global] = window[t.global];
      }
    });
    localStorage.setItem(key, JSON.stringify(snapshot));
  } catch (e) {
    // Quota busted or storage disabled — drop the cache silently. The
    // user just won't get page-refresh survival on this run.
    console.warn('persistEntra failed:', e && e.message ? e.message : e);
    try { localStorage.removeItem(key); } catch (_) {}
  }
}

function hydrateEntra() {
  var key = entraCacheKey();
  if (!key) return false;
  var raw;
  try { raw = localStorage.getItem(key); } catch (_) { return false; }
  if (!raw) return false;
  var snap;
  try { snap = JSON.parse(raw); } catch (_) { return false; }
  if (!snap) return false;

  // Hydrate globals first so composite views can read them.
  Object.keys(snap.data || {}).forEach(function(g) {
    try { window[g] = snap.data[g]; } catch (_) {}
  });
  if (snap.findings) gFindings = snap.findings;
  // Persist rolesByOid too — the Users table's Risk + Roles columns
  // depend on it, and it lives on window (not in a gXxxx global) so
  // the regular data restore loop above misses it.
  if (snap.rolesByOid) window.rolesByOid = snap.rolesByOid;

  // Restore each tbody's HTML — instant visual restoration without
  // re-rendering. Inline onclick handlers survive serialization.
  ENTRA_CACHE_TABS.forEach(function(t) {
    var el = document.getElementById(t.bodyId);
    if (el && snap.bodies && snap.bodies[t.bodyId] != null) {
      el.innerHTML = snap.bodies[t.bodyId];
    }
  });

  // Summary strip + last-activity stamp.
  Object.keys(snap.summary || {}).forEach(function(cat) {
    var el = document.querySelector('#entraSummary .count[data-cat="' + cat + '"]');
    if (el) {
      el.textContent = snap.summary[cat];
      el.classList.toggle('count-zero', snap.summary[cat] === '0');
    }
  });
  var meta = document.getElementById('entraSummaryMeta');
  if (meta && snap.summaryMeta) {
    meta.textContent = snap.summaryMeta.indexOf('cached') < 0
      ? snap.summaryMeta + ' (cached)'
      : snap.summaryMeta;
  }

  // Recompose the views that derive from globals.
  try { renderInteresting(); } catch (_) {}
  try { renderShadowAdmins(); } catch (_) {}
  try { renderExternalApps(); } catch (_) {}
  // Re-render the Users table now that rolesByOid is back — the cached
  // HTML may have been generated when Roles hadn't landed yet, so the
  // Risk + Roles columns could be empty. Replaying renderUsersTable
  // with the restored rolesByOid populates them correctly.
  if (gUsersData && gUsersData.length && typeof renderUsersTable === 'function') {
    try { renderUsersTable(gUsersData); } catch (_) {}
  }
  return true;
}

// Auto-hydrate on page load + when the active token changes.
document.addEventListener('DOMContentLoaded', function() {
  try { hydrateEntra(); } catch (e) { console.warn('hydrate boot failed:', e); }
});
document.addEventListener('azp:token-change', function() {
  // Switching tokens: blank everything visible, then try to hydrate the
  // new token's snapshot if one exists.
  ENTRA_CACHE_TABS.forEach(function(t) {
    var el = document.getElementById(t.bodyId);
    if (el) el.innerHTML = '';
  });
  document.querySelectorAll('#entraSummary .count').forEach(function(el) { el.textContent = '—'; });
  var meta = document.getElementById('entraSummaryMeta');
  if (meta) meta.textContent = 'Last activity: —';
  gFindings = {};
  try { hydrateEntra(); } catch (_) {}
});

/* ════════════════════════════════════════════════════════════════════
   GENERIC SECTION CACHE — Compute / KV / Storage / Logic Apps
   ════════════════════════════════════════════════════════════════════
   Each call to makeSectionCache(name, globals, bodyIds, summaryEl) returns
   {persist, hydrate}. Persist writes innerHTML for every body id + the
   listed window globals + the summary strip counts under localStorage
   `azp.<name>.v1.<active-token-id>`. Hydrate restores the same on
   page load / token switch. Mirrors the Entra cache pattern verbatim
   but in a small reusable factory so we don't duplicate it four
   times. Cleared only when a new SUCCESSFUL run replaces the snapshot;
   failure paths never write so previous data survives.
   ──────────────────────────────────────────────────────────────────── */
function makeSectionCache(name, globalNames, bodyIds, summaryElId, cardIds) {
  cardIds = cardIds || [];
  function key() {
    var tid = window.azpToken && window.azpToken.getActiveId ? window.azpToken.getActiveId() : '';
    return tid ? 'azp.' + name + '.v1.' + tid : '';
  }
  function persist() {
    var k = key();
    if (!k) return;
    try {
      var snap = { ts: new Date().toISOString(), bodies: {}, data: {}, summary: {}, cards: {} };
      bodyIds.forEach(function(id) {
        var el = document.getElementById(id);
        if (el) snap.bodies[id] = el.innerHTML;
      });
      globalNames.forEach(function(g) {
        if (typeof window[g] !== 'undefined') snap.data[g] = window[g];
      });
      if (summaryElId) {
        document.querySelectorAll('#' + summaryElId + ' .count').forEach(function(el) {
          snap.summary[el.getAttribute('data-cat')] = el.textContent;
        });
      }
      // Persist visibility of each section card so display:none wrappers
      // get re-shown on hydrate. Without this, restoring innerHTML into a
      // hidden card leaves the operator staring at a blank page.
      cardIds.forEach(function(id) {
        var el = document.getElementById(id);
        if (el) snap.cards[id] = el.style.display || '';
      });
      localStorage.setItem(k, JSON.stringify(snap));
    } catch (_) {}
  }
  function hydrate() {
    var k = key();
    if (!k) return false;
    var raw;
    try { raw = localStorage.getItem(k); } catch (_) { return false; }
    if (!raw) return false;
    var snap;
    try { snap = JSON.parse(raw); } catch (_) { return false; }
    if (!snap) return false;
    Object.keys(snap.data || {}).forEach(function(g) {
      try { window[g] = snap.data[g]; } catch (_) {}
    });
    Object.keys(snap.bodies || {}).forEach(function(id) {
      var el = document.getElementById(id);
      if (el && snap.bodies[id] != null) el.innerHTML = snap.bodies[id];
    });
    if (summaryElId) {
      Object.keys(snap.summary || {}).forEach(function(cat) {
        var el = document.querySelector('#' + summaryElId + ' .count[data-cat="' + cat + '"]');
        if (el) {
          el.textContent = snap.summary[cat];
          el.classList.toggle('count-zero', snap.summary[cat] === '0');
        }
      });
    }
    Object.keys(snap.cards || {}).forEach(function(id) {
      var el = document.getElementById(id);
      if (el) el.style.display = snap.cards[id];
    });
    return true;
  }
  return { persist: persist, hydrate: hydrate };
}

window.SECTION_CACHES = {
  compute:   makeSectionCache('compute',   ['gComputeData'],
                              ['enumTbody'], 'enumSummary',
                              ['enumResultsCard']),
  kv:        makeSectionCache('kv',        ['gKVData', 'gKVActiveVault'],
                              ['kvVaultsBody', 'kvSecretsBody', 'kvCertsBody'], null,
                              ['kvVaultsCard', 'kvSecretsCard', 'kvCertsCard']),
  storage:   makeSectionCache('storage',   ['gStorageData', 'gStorageContainersByAccount', 'gStorageBlobsByKey'],
                              ['storageAccountsBody', 'storageContainersBody', 'storageBlobsBody'], null,
                              ['storageAccountsCard', 'storageContainersCard', 'storageBlobsCard']),
  logicapps: makeSectionCache('logicapps', ['gLogicAppsData'],
                              ['logicappsTbody'], null),
};

// Hydrate on page load + token change.
document.addEventListener('DOMContentLoaded', function() {
  Object.keys(window.SECTION_CACHES).forEach(function(n) {
    try { window.SECTION_CACHES[n].hydrate(); } catch (_) {}
  });
});
document.addEventListener('azp:token-change', function() {
  Object.keys(window.SECTION_CACHES).forEach(function(n) {
    try { window.SECTION_CACHES[n].hydrate(); } catch (_) {}
  });
});

// standard summary strip. Each renderFn pumps its count in here; the
// strip + last-activity stamp updates as categories complete during a
// parallel Enumerate All.
function setEntraCount(cat, n) {
  var el = document.querySelector('#entraSummary .count[data-cat="' + cat + '"]');
  if (!el) return;
  el.textContent = (n == null) ? '—' : String(n);
  el.classList.toggle('count-zero', n === 0);
}
function stampEntraActivity() {
  var meta = document.getElementById('entraSummaryMeta');
  if (!meta) return;
  var d = new Date();
  function pad(n) { return n < 10 ? '0' + n : '' + n; }
  meta.textContent = 'Last activity: ' +
    d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' +
    pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
}

// Bucket-based sort: severity high → low, then alpha on labelKey.
function sortBySeverity(rows, sevFn, labelKey) {
  return rows.slice().sort(function(a, b) {
    var as = ENTRA_SEV_ORDER[sevFn(a)];
    var bs = ENTRA_SEV_ORDER[sevFn(b)];
    if (as !== bs) return as - bs;
    var al = String((a[labelKey] || a.displayName || '')).toLowerCase();
    var bl = String((b[labelKey] || b.displayName || '')).toLowerCase();
    return al.localeCompare(bl);
  });
}

// Row-rank helpers used by the per-tab sorters so high-signal rows float
// to the top. Higher = more interesting. Each tab's sorter calls into
// the right helper and falls back to alpha on the display field.
function userRiskRank(u) {
  var roles = (window.rolesByOid && window.rolesByOid[u.id]) || [];
  var tier0 = roles.some(function(r) { return r.tier0; });
  var guest = u.userType === 'Guest';
  var disabled = u.accountEnabled === false;
  var last = u.signInActivity && u.signInActivity.lastSignInDateTime;
  var dormant = last && (Date.now() - new Date(last).getTime()) / 86400000 >= 90;
  if (tier0 && guest)              return 100;  // critical
  if (tier0 && u.onPremisesSyncEnabled === true) return 95;
  if (tier0 && disabled)           return 80;
  if (tier0 && dormant)            return 70;
  if (tier0)                       return 50;
  if (guest && roles.length > 0)   return 40;
  if (guest)                       return 20;
  if (disabled)                    return 5;
  return 0;
}
function spRiskRank(s) {
  var riskyReply = (s.replyUrls || []).some(function(u) {
    u = String(u).toLowerCase();
    return u.indexOf('localhost') >= 0 || u.indexOf('*') >= 0 ||
           u.indexOf('.azurewebsites.net') >= 0 ||
           (u.indexOf('http://') === 0 && u.indexOf('http://localhost') !== 0);
  });
  var enabled = s.accountEnabled !== false;
  var external = s.appOwnerOrganizationId && s.appOwnerOrganizationId !== 'f8cdef31-a31e-4b4a-93e4-5f571e91255a';
  var mt = s.signInAudience === 'AzureADMultipleOrgs' || s.signInAudience === 'AzureADandPersonalMicrosoftAccount';
  if (riskyReply && enabled)         return 100;
  if (mt && external && enabled)     return 80;
  if (s.servicePrincipalType === 'Legacy' && enabled) return 30;
  if (!enabled)                       return 0;
  return 10;
}
function appRiskRank(a) {
  if (a.signInAudience === 'AzureADandPersonalMicrosoftAccount') return 100;
  if (a.signInAudience === 'AzureADMultipleOrgs') return 50;
  return 0;
}
function deviceRiskRank(d) {
  if (d.isCompliant === false) return 50;
  if (d.isManaged === false)   return 5;
  return 0;
}
function roleRiskRank(r) {
  var tier0 = !!TIER0_ROLE_TEMPLATES[r.roleTemplateId];
  var memberCount = (r.members || []).length;
  if (tier0 && memberCount > 0) return 100 - Math.min(memberCount, 20);
  if (tier0)                    return 60;
  if (memberCount > 0)          return 20 + Math.min(memberCount, 20);
  return 0;
}

var __interestingFilter = '';

window.filterInteresting = function(q) {
  __interestingFilter = (q || '').toLowerCase();
  renderInteresting();
};

// standard Most Interesting: per-section schemas, not a generic
// Severity/Name/Why table. Each section has its own columns and is
// derived from gFindings + the raw category data so we can render
// specific signal (UPN, membership rule, capability path) instead of
// dumping 73 rows of "this SP is multi-tenant".
function renderInteresting() {
  var host         = document.getElementById('interestingSections');
  var totalBadge   = document.getElementById('interestingTotal');
  var tabCountBadge = document.getElementById('interestingCount');
  if (!host) return;

  var sections = [];

  // ── High-risk users ─────────────────────────────────────
  // Columns: Risk / UPN / Display name / Top finding
  var users = (gFindings['Users'] || [])
    .filter(function(f) { return f.severity === 'critical' || f.severity === 'high'; })
    .sort(function(a, b) { return (SEV_RANK[a.severity] || 9) - (SEV_RANK[b.severity] || 9); });
  if (users.length) {
    sections.push({
      id: 'high-risk-users',
      title: 'High-risk users',
      subtitle: 'tier-0 holders, guests-with-power, shadow-admin paths',
      headers: ['Risk', 'UPN', 'Display name', 'Top finding'],
      rows: users.map(function(f) {
        return {
          rowCls: 'risk-' + f.severity,
          cells: [
            SEV_BADGE[f.severity],
            '<span class="mono">' + esc(f.upn || f.name) + '</span>',
            esc(f.displayName || ''),
            '<b>' + esc(f.topFinding || '') + '</b>',
          ],
          searchText: (f.upn || '') + ' ' + (f.displayName || '') + ' ' + (f.topFinding || '') + ' ' + f.severity,
        };
      }),
    });
  }

  // ── Dynamic groups ──────────────────────────────────────
  // Columns: Display name / Membership rule / Description
  // Only show dynamic groups (admin-pattern non-dynamic groups land in
  // their own section if we add one — for now they're in High-risk users
  // via the role correlation).
  var dynGroups = (gFindings['Groups'] || [])
    .filter(function(f) { return f.isDynamic; });
  if (dynGroups.length) {
    sections.push({
      id: 'dynamic-groups',
      title: 'Dynamic groups',
      subtitle: 'membership-rule abuse surface — control a source attribute → join → inherit role grants',
      headers: ['Display name', 'Membership rule', 'Description'],
      rows: dynGroups.map(function(f) {
        var rule = f.membershipRule || '';
        var ruleShort = rule.length > 70 ? rule.slice(0, 70) + '…' : rule;
        return {
          rowCls: 'risk-' + f.severity,
          cells: [
            '<b>' + esc(f.displayName || f.name) + '</b>',
            rule
              ? '<span class="mono small" title="' + esc(rule) + '">' + esc(ruleShort) + '</span>'
              : '<span class="dim small">—</span>',
            f.description
              ? '<span class="dim small">' + esc(f.description.slice(0, 80)) + (f.description.length > 80 ? '…' : '') + '</span>'
              : '<span class="dim small">—</span>',
          ],
          searchText: (f.displayName || '') + ' ' + (rule) + ' ' + (f.description || ''),
        };
      }),
    });
  }

  // ── Apps with dangerous permissions ─────────────────────
  // Columns: Display name / Dangerous perms / Publisher
  // Source: applications whose requiredResourceAccess declares one of the
  // app-permission IDs in DANGEROUS_APP_PERMS (Application.ReadWrite.*,
  // AppRoleAssignment.ReadWrite.*, RoleManagement.ReadWrite.Directory,
  // Directory.ReadWrite.All, etc.). Duplicates in the perms array are
  // preserved — declaring "Application.ReadWrite.OwnedBy" twice is itself
  // a signal worth showing.
  var dangerApps = (gFindings['Applications'] || [])
    .filter(function(f) { return f.dangerousPerms && f.dangerousPerms.length > 0; });
  if (dangerApps.length) {
    sections.push({
      id: 'dangerous-apps',
      title: 'Apps with dangerous permissions',
      subtitle: 'declared Graph application permissions that own the directory once granted — owners + added credentials are shadow admins',
      headers: ['Display name', 'Dangerous perms', 'Publisher'],
      rows: dangerApps.map(function(f) {
        var perms = (f.dangerousPerms || []).map(function(p) {
          return '<span class="entra-badge entra-badge-danger">' + esc(p) + '</span>';
        }).join(' ');
        return {
          rowCls: 'risk-critical',
          cells: [
            '<b>' + esc(f.displayName || f.name) + '</b>',
            '<span class="entra-badge-row">' + perms + '</span>',
            f.publisher
              ? '<span class="dim small">' + esc(f.publisher) + '</span>'
              : '<span class="dim small">—</span>',
          ],
          searchText: (f.displayName || '') + ' ' + ((f.dangerousPerms || []).join(' ')) + ' ' + (f.publisher || ''),
        };
      }),
    });
  }

  // ── Service Principals with dangerous permissions ───────
  // SOURCE: gFindings['SP Dangerous Perms'] — populated by
  // runGraphAppRoleGrantsEnum after grouping the Microsoft Graph
  // /appRoleAssignedTo feed by principal id. These are SPs that have
  // *actually* been granted (consented in this tenant) dangerous Graph
  // app permissions. Distinct from "Apps with dangerous permissions"
  // which sources from app registrations' requiredResourceAccess (what
  // the app DECLARES it wants, not what's been consented).
  var dangerSPs = gFindings['SP Dangerous Perms'] || [];
  if (dangerSPs.length) {
    dangerSPs.sort(function(a, b) {
      return (b.dangerousPerms || []).length - (a.dangerousPerms || []).length;
    });
    sections.push({
      id: 'sp-dangerous-perms',
      title: 'Service Principals with dangerous permissions',
      subtitle: 'SPs that have been granted dangerous Graph application roles — owners + added credentials are shadow admins',
      headers: ['Display name', 'Type', 'Granted dangerous perms', 'Publisher'],
      rows: dangerSPs.map(function(f) {
        var perms = (f.dangerousPerms || []).map(function(p) {
          return '<span class="entra-badge entra-badge-danger">' + esc(p) + '</span>';
        }).join(' ');
        var typeBadge = '<span class="entra-badge entra-badge-warn">' + esc(f.principalType || 'ServicePrincipal') + '</span>';
        return {
          rowCls: 'risk-critical',
          cells: [
            '<b>' + esc(f.displayName || f.name) + '</b>',
            typeBadge,
            '<span class="entra-badge-row">' + perms + '</span>',
            f.publisher
              ? '<span class="dim small">' + esc(f.publisher) + '</span>'
              : '<span class="dim small">—</span>',
          ],
          searchText: (f.displayName || '') + ' ' + ((f.dangerousPerms || []).join(' ')) + ' ' + (f.publisher || '') + ' ' + (f.principalType || ''),
        };
      }),
    });
  }

  // ── Tenant-wide OAuth grants ────────────────────────────
  // standard columns: Client / Resource / Scope / Consent
  // Source: critical OAuth2 grants pushed by runOAuthGrantsEnum (the
  // AllPrincipals + dangerous-scope set). These are tenant-wide consents
  // — every user already has the surface — and deserve their own callout
  // separate from the Shadow Admins composite.
  var dangerGrants = (gFindings['OAuth2 Grants'] || [])
    .filter(function(f) { return f.severity === 'critical' || f.severity === 'high'; });
  if (dangerGrants.length) {
    sections.push({
      id: 'oauth-grants',
      title: 'Tenant-wide OAuth grants',
      subtitle: 'delegated consents with dangerous scope — every user inherits the surface when consentType = AllPrincipals',
      headers: ['Client', 'Resource', 'Scope', 'Consent'],
      rows: dangerGrants.map(function(f) {
        var raw = f.rawGrant || {};
        var consent = raw.consentType === 'AllPrincipals'
          ? '<span class="entra-badge entra-badge-danger">all principals</span>'
          : '<span class="entra-badge">' + esc(raw.consentType || '—') + '</span>';
        var clientLabel   = typeof labelOrGuid === 'function' ? labelOrGuid(raw.clientId)   : esc(raw.clientId || '');
        var resourceLabel = typeof labelOrGuid === 'function' ? labelOrGuid(raw.resourceId) : esc(raw.resourceId || '');
        var scope = raw.scope || '';
        var scopeShort = scope.length > 90 ? scope.slice(0, 90) + '…' : scope;
        return {
          rowCls: 'risk-' + f.severity,
          cells: [
            clientLabel,
            resourceLabel,
            '<span class="mono small" title="' + esc(scope) + '">' + esc(scopeShort) + '</span>',
            consent,
          ],
          searchText: (raw.scope || '') + ' ' + (raw.consentType || '') + ' ' + (raw.clientId || '') + ' ' + (raw.resourceId || ''),
        };
      }),
    });
  }

  // ── Shadow admins (composite) ───────────────────────────
  // Columns: Kind / Principal / Capability / Why
  // Composite of every non-role privilege path the data surfaces:
  //   - application: app with dangerous Graph perms (owner or added
  //     credential becomes shadow admin once consented)
  //   - application: Service Principal holding a tier-0 directory role
  //   - dynamic_group: membership rule references admin attributes
  //   - oauth_grant: AllPrincipals + dangerous scope (tenant-wide)
  var shadow = [];

  // Service Principals with dangerous *granted* permissions — the
  // consented-in-this-tenant shadow admins. Standard pattern.
  (gFindings['SP Dangerous Perms'] || []).forEach(function(f) {
    shadow.push({
      kind: 'application',
      principal: f.displayName || f.name,
      capability: JSON.stringify(f.dangerousPerms || []),
      why: 'any owner or added credential is a shadow admin',
      severity: 'critical',
    });
  });

  // App registrations declaring dangerous perms — same exposure once
  // consented. Distinct from the SP set because not every dangerous
  // declaration has been granted yet.
  dangerApps.forEach(function(f) {
    shadow.push({
      kind: 'application_registration',
      principal: f.displayName || f.name,
      capability: JSON.stringify(f.dangerousPerms || []),
      why: 'requests dangerous perms — once consented, any owner or added credential becomes shadow admin',
      severity: 'critical',
    });
  });

  // SPs holding tier-0 directory roles (these are critical Directory
  // Roles findings, pushed by runRolesEnum with "Service Principal holds"
  // in the why text).
  (gFindings['Directory Roles'] || []).forEach(function(f) {
    if (f.severity !== 'critical') return;
    if (!/Service Principal holds/i.test(f.why || '')) return;
    shadow.push({
      kind: 'application',
      principal: f.name,
      capability: f.why,
      why: 'non-human privileged identity — audit credential expiry',
      severity: 'critical',
    });
  });

  // Dynamic groups whose membership rule references admin attributes.
  dynGroups.forEach(function(f) {
    var rule = f.membershipRule || '';
    if (!/admin|priv|role|owner|root|global/i.test(rule + ' ' + (f.displayName || ''))) return;
    shadow.push({
      kind: 'dynamic_group',
      principal: f.displayName || f.name,
      capability: rule || '—',
      why: 'membership rule references role/admin attributes',
      severity: f.severity || 'high',
    });
  });

  // AllPrincipals OAuth grants of dangerous scopes — tenant-wide consent
  // means every user already has the surface.
  (gFindings['OAuth2 Grants'] || []).forEach(function(f) {
    if (f.severity !== 'critical') return;
    shadow.push({
      kind: 'oauth_grant',
      principal: f.name,
      capability: f.why || '',
      why: 'AllPrincipals grant — every user in the tenant inherits the surface',
      severity: 'critical',
    });
  });

  if (shadow.length) {
    // Sort by severity bucket then alpha within bucket so apps + SP
    // criticals lead, then dynamic groups, etc.
    shadow.sort(function(a, b) {
      var as = ENTRA_SEV_ORDER[a.severity];
      var bs = ENTRA_SEV_ORDER[b.severity];
      if (as !== bs) return as - bs;
      return (a.principal || '').localeCompare(b.principal || '');
    });
    sections.push({
      id: 'shadow-admins',
      title: 'Shadow admins',
      subtitle: 'non-role privilege paths — privileged identity that doesn\'t show in the role assignments list',
      headers: ['Kind', 'Principal', 'Capability', 'Why'],
      rows: shadow.map(function(s) {
        var capShort = s.capability && s.capability.length > 80 ? s.capability.slice(0, 80) + '…' : (s.capability || '—');
        return {
          rowCls: 'risk-' + s.severity,
          cells: [
            '<span class="entra-badge entra-badge-warn">' + esc(s.kind) + '</span>',
            '<b>' + esc(s.principal) + '</b>',
            '<span class="mono small" title="' + esc(s.capability || '') + '">' + esc(capShort) + '</span>',
            '<span class="dim">' + esc(s.why) + '</span>',
          ],
          searchText: s.kind + ' ' + s.principal + ' ' + (s.capability || '') + ' ' + s.why,
        };
      }),
    });
  }

  // ── Render ──────────────────────────────────────────────
  var q = __interestingFilter;
  var totalAll = 0;
  var totalVisible = 0;
  var sectionsHtml = '';

  sections.forEach(function(s) {
    var visible = q
      ? s.rows.filter(function(r) { return r.searchText.toLowerCase().indexOf(q) >= 0; })
      : s.rows;
    totalAll += s.rows.length;
    totalVisible += visible.length;
    if (!visible.length) return;

    var headHtml = '<tr>' + s.headers.map(function(h) { return '<th>' + esc(h) + '</th>'; }).join('') + '</tr>';
    var bodyHtml = visible.map(function(r) {
      return '<tr class="' + (r.rowCls || '') + '">' + r.cells.map(function(c) { return '<td>' + c + '</td>'; }).join('') + '</tr>';
    }).join('');

    sectionsHtml +=
      '<section class="entra-interesting-section" id="ei-' + s.id + '">' +
        '<header class="entra-interesting-head">' +
          '<h3>' + esc(s.title) + '</h3>' +
          '<span class="dim small">' + visible.length +
            (visible.length !== s.rows.length ? ' / ' + s.rows.length : '') +
            (s.subtitle ? ' — ' + esc(s.subtitle) : '') +
          '</span>' +
        '</header>' +
        '<div class="tbl-wrap">' +
          '<table class="entra-interesting-table">' +
            '<thead>' + headHtml + '</thead>' +
            '<tbody>' + bodyHtml + '</tbody>' +
          '</table>' +
        '</div>' +
      '</section>';
  });

  if (tabCountBadge) tabCountBadge.textContent = totalAll;
  if (totalBadge) {
    totalBadge.textContent = q && totalVisible !== totalAll
      ? totalVisible + ' / ' + totalAll + ' findings'
      : totalAll + ' finding' + (totalAll === 1 ? '' : 's');
  }

  if (!totalAll) {
    host.innerHTML = '<div class="dim" style="padding:24px;text-align:center;font-style:italic">' +
      'No findings yet — hit <strong>Enumerate All</strong> above.</div>';
    return;
  }
  if (!totalVisible) {
    host.innerHTML = '<div class="dim" style="padding:24px;text-align:center;font-style:italic">' +
      'No findings match this filter.</div>';
    return;
  }
  host.innerHTML = sectionsHtml;
}

// GA + other tier-0 directory roles — show as critical regardless of count.
var TIER0_ROLE_TEMPLATES = {
  '62e90394-69f5-4237-9190-012177145e10': 'Global Administrator',
  'e8611ab8-c189-46e8-94e1-60213ab1f814': 'Privileged Role Administrator',
  'fe930be7-5e62-47db-91af-98c3a49a38b1': 'User Administrator',
  '194ae4cb-b126-40b2-bd5b-6091b380977d': 'Security Administrator',
  '729827e3-9c14-49f7-bb1b-9608f156bbb8': 'Helpdesk Administrator',
  '7be44c8a-adaf-4e2a-84d6-ab2649e08a13': 'Privileged Authentication Administrator',
};

/* ── Users (Entra) ──────────────────────────────────────── */
var gUsersData = [], gRolesData = [];

async function doEnumerateAll() {
  var btn = document.getElementById('entraEnumerateAllBtn');
  // Require an active token up front; otherwise every fetch 400s and we
  // would dishonestly report success.
  if (!window.azpToken.getActiveId()) {
    showStatus('entra', 'error', '\u2717 No active token — set one on the Tokens page first.');
    return;
  }
  if (btn) btn.disabled = true;
  showStatus('entra', 'running', 'Enumerating directory via Microsoft Graph (7 categories in parallel)…');

  var labels = ['Users', 'Service Principals', 'Groups', 'Directory Roles', 'Devices', 'Applications', 'Conditional Access',
                'Admin Units', 'OAuth2 Grants', 'Tenant Policy', 'Group Owners', 'SP Dangerous Perms'];
  var results = await Promise.allSettled([
    runUsersEnum(),
    runSpsEnum(),
    runGroupsEnum(),
    runRolesEnum(),
    runDevicesEnum(),
    runAppsEnum(),
    runCapsEnum(),
    runAdminUnitsEnum(),
    runOAuthGrantsEnum(),
    runTenantPolicyEnum(),
    runGroupOwnersEnum(),
    runGraphAppRoleGrantsEnum(),
  ]);
  if (gUsersData && gUsersData.length) rerenderUsers();

  // Each rejection still hits the console for DevTools-side inspection;
  // the Dev Log already has the full reason via runGraphSection's catch.
  results.forEach(function(r, idx) {
    if (r.status === 'rejected') {
      console.error('[entra] ' + labels[idx] + ' failed:', r.reason && r.reason.message ? r.reason.message : r.reason);
    }
  });

  var ok = 0;
  var fails = [];
  results.forEach(function(r, idx) {
    if (r.status === 'fulfilled') ok++;
    else {
      var raw = (r.reason && r.reason.message) ? r.reason.message : String(r.reason);
      fails.push({ label: labels[idx], msg: parseGraphErr(raw) });
    }
  });

  // Status line carries only what failed + why. Per-category counts live
  // in the summary strip above the sub-tabs — duplicating them here was
  // crowding the title row off the page on partial failures.
  var failureLines = results.map(function(r, idx) {
    if (r.status === 'fulfilled') return null;
    var raw = (r.reason && r.reason.message) ? r.reason.message : String(r.reason);
    return labels[idx] + ': ' + parseGraphErrShort(raw);
  }).filter(Boolean);

  stampEntraActivity();
  try { persistEntra(); } catch (_) {}

  if (btn) btn.disabled = false;
  if (fails.length === 0) {
    showStatus('entra', 'done', '\u2713 All ' + ok + ' categories enumerated');
  } else if (ok === 0) {
    showStatus('entra', 'error', '\u2717 All categories failed — ' + failureLines[0]);
  } else {
    showStatus('entra', 'done', '\u26a0 ' + ok + ' ok, ' + fails.length + ' failed — ' + failureLines.join(' \u00b7 '));
  }
}

// Extract a friendly message out of a Graph error string of the form
// "graph error 403: { error: { code: ..., message: ... } }". Adds a
// short hint for common Graph error codes whose root cause is usually
// elsewhere than the literal message (scope vs role vs tenant policy).
function parseGraphErr(raw) {
  if (!raw) return '(no message)';
  var m = raw.match(/(\d{3})[:\s]+(\{[\s\S]+\})/);
  if (m) {
    try {
      var obj = JSON.parse(m[2]);
      var inner = obj && obj.error;
      if (inner) {
        var code = inner.code || ('HTTP ' + m[1]);
        var msg  = inner.message || '';
        var firstSentence = msg.split('. ')[0] || msg;
        if (firstSentence.length > 110) firstSentence = firstSentence.slice(0, 110) + '\u2026';
        var hint = GRAPH_ERR_HINTS[code];
        return code + (firstSentence ? ' — ' + firstSentence : '') + (hint ? ' [hint: ' + hint + ']' : '');
      }
    } catch(_) {}
    return 'HTTP ' + m[1];
  }
  return raw.length > 100 ? raw.slice(0, 100) + '\u2026' : raw;
}

// Short variant — same code+first-sentence extraction as parseGraphErr,
// but caps the sentence tighter and drops the long "[hint: …]" suffix.
// Used by doEnumerateAll's status line where there's no room for the
// diagnostic prose. The full hint still surfaces in the Dev Log + each
// runGraphSection's per-category showStatus call.
function parseGraphErrShort(raw) {
  if (!raw) return '(no message)';
  var m = raw.match(/(\d{3})[:\s]+(\{[\s\S]+\})/);
  if (m) {
    try {
      var obj = JSON.parse(m[2]);
      var inner = obj && obj.error;
      if (inner) {
        var code = inner.code || ('HTTP ' + m[1]);
        var msg  = inner.message || '';
        var firstSentence = msg.split('. ')[0] || msg;
        if (firstSentence.length > 70) firstSentence = firstSentence.slice(0, 70) + '…';
        return code + (firstSentence ? ' — ' + firstSentence : '');
      }
    } catch(_) {}
    return 'HTTP ' + m[1];
  }
  return raw.length > 70 ? raw.slice(0, 70) + '…' : raw;
}

// Per-code hints for Graph errors. Keep each one short — the master
// status line is already crowded once it lists every failed category.
var GRAPH_ERR_HINTS = {
  // 403 — tenant restriction (NOT a scope problem). The signed-in user
  // doesn't hold a directory role this tenant requires, OR the token's scp
  // claim doesn't actually include the scope you requested (Office .default
  // never grants User.Read.All / Directory.Read.All even if you typed those
  // scopes — check the Capabilities tab on the active token).
  'Authentication_RequestFromUnsupportedUserRole':
    "tenant-restricted call. Check the active token's scp claim in the Capabilities tab — Office .default may not include User.Read.All / Directory.Read.All even if you typed those scopes. Also confirm the signed-in account holds Directory Readers (or higher) in this tenant",
  // 403 — needs a privileged role on top of Policy.Read.All.
  'AccessDenied':
    "permission-gated endpoint. Conditional Access / Audit data requires a role like Security Reader, Conditional Access Administrator, or Global Reader — Directory.Read.All alone isn't enough",
  // 403 — scope missing entirely.
  'Authorization_RequestDenied':
    "the requested scope isn't on the token. Re-acquire with the correct delegated permission (e.g. Directory.Read.All instead of .default)",
  // 401 — token expired or signed with the wrong key.
  'InvalidAuthenticationToken':
    "click Refresh in the top bar to mint a fresh access token via the refresh token",
  // 429 — productivity-app FOCI quota.
  'TooManyRequests':
    "client is on the productivity-app Graph quota (Office/Teams/OneDrive Sync). Use Microsoft Graph PowerShell or Azure CLI for bulk enumeration",
};

function rerenderUsers() {
  // Walk through cached users + rolesByOid to rebuild the table without a
  // second fetch. Calls renderUsersTable directly now that it's extracted.
  var rows = gUsersData;
  if (!rows || !rows.length) return;
  renderUsersTable(rows);
  return;
  // Legacy fallback below — kept until the entraRenderUsers shim is
  // confirmed unused (it isn't, but the new direct call wins).
  if (typeof window.entraRenderUsers === 'function') window.entraRenderUsers(rows);
}

// Extracted so runRolesEnum can re-fire it once rolesByOid is populated —
// the user table's Risk + Roles columns depend on the cross-reference,
// and Promise.allSettled gives no ordering guarantee. Was previously a
// no-op shim that triggered a wasted re-fetch.
function renderUsersTable(rows) {
      gUsersData = rows;
      clearFindings('Users');

      // Default sort: severity bucket high → low, alpha by UPN within each
      // bucket. Same model used on every Entra tab for visual consistency.
      rows = sortBySeverity(rows, userSev, 'userPrincipalName');

      var html = '';
      rows.forEach(function(u) {
        var t = u.userType || 'Member';
        var isGuest    = t === 'Guest';
        var isDisabled = u.accountEnabled === false;
        // Status dot. dormant = enabled but no sign-in for >=90d.
        var last = u.signInActivity && u.signInActivity.lastSignInDateTime;
        var dormant = false;
        if (last) {
          var ageDays = (Date.now() - new Date(last).getTime()) / 86400000;
          dormant = ageDays >= 90;
        }
        var dotCls = isDisabled ? 'entra-dot-off-strong'
                  : !last ? 'entra-dot-unknown'
                  : dormant ? 'entra-dot-warn'
                  : 'entra-dot-ok';
        var dotTitle = isDisabled ? 'disabled'
                    : !last ? 'enabled (sign-in unknown — premium-only data)'
                    : dormant ? 'enabled but dormant (>=90d since sign-in)'
                    : 'enabled & active';
        // Risk + roles cross-ref using window.rolesByOid populated by roles enumeration.
        var roles = (window.rolesByOid && window.rolesByOid[u.id]) || [];
        var hasTier0Role = roles.some(function(r) { return r.tier0; });
        var rowCls = entraRowCls(userSev(u));
        var risk = userSev(u) === 'none' ? '' : userSev(u);
        var riskBadge = risk
          ? SEV_BADGE[risk]
          : '<span class="dim small">—</span>';
        // Attack-path findings only — being an admin isn't a finding by
        // itself. We surface admin accounts that are *also* something
        // unusual: external (Guest), shadow-admin-by-AD-compromise (on-prem
        // synced), or stale (disabled-but-still-privileged config drift).
        // Most Interesting > High-risk users carries UPN + displayName +
        // a one-line "Top finding" (the top role name, not the long why text).
        // Build the extras once so each push attaches them.
        var tier0Names = roles.filter(function(r){return r.tier0;}).map(function(r){return r.name;}).join(', ');
        var topRole = tier0Names ? tier0Names.split(', ')[0]
                     : roles.length ? roles[0].name : '';
        var userExtras = {
          upn: u.userPrincipalName || '',
          displayName: u.displayName || '',
          topFinding: topRole || (isGuest ? 'Guest user' : ''),
        };
        if (hasTier0Role && isGuest) {
          pushFinding('Users', 'critical', u.userPrincipalName || u.displayName, 'Guest holding tier-0 role (' + tier0Names + ') — external identity with directory-admin power', userExtras);
        } else if (hasTier0Role && u.onPremisesSyncEnabled === true) {
          pushFinding('Users', 'critical', u.userPrincipalName || u.displayName, 'On-prem-synced account with tier-0 role (' + tier0Names + ') — cloud compromise on AD-compromise path', userExtras);
        } else if (hasTier0Role && isDisabled) {
          pushFinding('Users', 'high', u.userPrincipalName || u.displayName, 'Disabled account still holds tier-0 role (' + tier0Names + ') — config drift, re-enable path to instant admin', userExtras);
        } else if (hasTier0Role && dormant) {
          pushFinding('Users', 'high', u.userPrincipalName || u.displayName, 'Tier-0 role-holder dormant ≥ 90 days (' + tier0Names + ') — abandoned admin account', userExtras);
        } else if (hasTier0Role) {
          // Plain tier-0 holder — surface as critical in Most Interesting (the
          // shows every Global Admin in High-risk users by default; the prior
          // "default roles don't matter" guidance was for the per-table tints,
          // not the Most Interesting view itself).
          pushFinding('Users', 'critical', u.userPrincipalName || u.displayName, 'Holds tier-0 role: ' + tier0Names, userExtras);
        } else if (isGuest && roles.length > 0) {
          pushFinding('Users', 'high', u.userPrincipalName || u.displayName, 'Guest holding directory role(s): ' + roles.map(function(r){return r.name;}).join(', '), userExtras);
        }
        var typeBadge = isGuest
          ? '<span class="badge badge-yellow">Guest</span>'
          : '<span class="badge badge-gray">' + esc(t) + '</span>';
        var rolesHtml = roles.length
          ? roles.slice(0, 3).map(function(r) {
              return '<span class="badge ' + (r.tier0 ? 'badge-red' : 'badge-yellow') + '" style="font-size:9px;margin:1px">' + esc(r.name) + '</span>';
            }).join('') + (roles.length > 3 ? '<span class="dim small"> +' + (roles.length - 3) + '</span>' : '')
          : '<span class="dim small">—</span>';
        var jobShort = u.jobTitle && u.jobTitle.length > 28 ? u.jobTitle.slice(0, 28) + '…' : (u.jobTitle || '');
        var lastShort = last
          ? new Date(last).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
          : '<span class="dim small">—</span>';
        html += '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') + ' data-row-id="' + esc(u.id || '') + '" data-cat="users">' +
          '<td class="mono"><b>' + fmt(u.userPrincipalName) + '</b></td>' +
          '<td>' + fmt(u.displayName) + '</td>' +
          '<td class="dim" title="' + esc(u.jobTitle || '') + '">' + (jobShort ? esc(jobShort) : '<span class="dim">—</span>') + '</td>' +
          '<td>' + typeBadge + '</td>' +
          '<td>' + riskBadge + '</td>' +
          '<td style="white-space:normal">' + rolesHtml + '</td>' +
          '<td class="dim">' + lastShort + '</td></tr>';
      });
  var bodyEl = document.getElementById('usersBody');
  if (bodyEl) bodyEl.innerHTML = html || emptyRow(7, 'No users returned.');
  renderInteresting();
  // Principal lookups in OAuth grants depend on this cache — re-render
  // so the Principal column resolves UPNs.
  if (gOAuthGrantsData && gOAuthGrantsData.length) renderOAuthGrantsTable(gOAuthGrantsData);
}

async function runUsersEnum() {
  return runGraphSection({
    endpoint:      '/api/entra/users',
    selId:         'usersTokenSel',
    btnId:         'usersRunBtn',
    statusPrefix:  'users',
    bodyId:        'usersBody',
    renderFn:      renderUsersTable,
  });
}

/* ── Service Principals (Entra) ────────────────────────── */
async function runSpsEnum() {
  return runGraphSection({
    endpoint:      '/api/entra/serviceprincipals',
    selId:         'spsTokenSel',
    btnId:         'spsRunBtn',
    statusPrefix:  'sps',
    bodyId:        'spsBody',
    renderFn: function(rows) {
      clearFindings('Service Principals');
      var MS_TENANT = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a';
      gSpsData = rows; // feed the External Apps tab
      rows = sortBySeverity(rows, spSev, 'displayName');
      var html = '';
      rows.forEach(function(s) {
        var replyCount = (s.replyUrls && s.replyUrls.length) || 0;
        var replies = replyCount
          ? replyCount + ' URL' + (replyCount === 1 ? '' : 's')
          : '<span style="color:var(--color-fg-dim)">—</span>';
        var isLegacy   = s.servicePrincipalType === 'Legacy';
        var isExternal = s.appOwnerOrganizationId && s.appOwnerOrganizationId !== MS_TENANT;
        var isDisabled = s.accountEnabled === false;
        var multiTenant = s.signInAudience === 'AzureADMultipleOrgs' || s.signInAudience === 'AzureADandPersonalMicrosoftAccount';
        // Risky reply URLs: localhost in prod, wildcard hosts, azurewebsites
        // hosts (subdomain takeover surface), HTTP (downgrade). Compute once
        // and use the same boolean for the finding push AND the row tint so
        // the colouring stays consistent with the severity.
        var riskyReplies = (s.replyUrls || []).filter(function(u) {
          u = String(u).toLowerCase();
          return u.indexOf('localhost') >= 0 ||
                 u.indexOf('*') >= 0 ||
                 u.indexOf('.azurewebsites.net') >= 0 ||
                 (u.indexOf('http://') === 0 && u.indexOf('http://localhost') !== 0);
        });
        var hasRiskyReply = riskyReplies.length > 0 && !isDisabled;
        var isExtMultiTenant = multiTenant && isExternal && !isDisabled;
        var isEnabledLegacy = isLegacy && !isDisabled;
        // Row tint derives from the SAME criteria as the findings, so every
        // flagged SP visibly screams. Prior version painted only legacy +
        // multi-tenant, leaving risky-reply SPs (the most critical class)
        // visually neutral while listed as critical in findings.
        var rowCls = entraRowCls(spSev(s));
        if (hasRiskyReply) {
          pushFinding('Service Principals', 'critical', s.displayName,
            'Risky reply URL(s): ' + riskyReplies.slice(0, 2).join(', ') +
            (riskyReplies.length > 2 ? ' (+' + (riskyReplies.length - 2) + ' more)' : '') +
            ' — subdomain takeover / localhost-in-prod / wildcard surface');
        }
        if (isExtMultiTenant) {
          pushFinding('Service Principals', 'high', s.displayName,
            'External multi-tenant SP — third-party tenant (' + (s.appOwnerOrganizationId||'').substring(0,8) +
            '…) granted directory presence; audit appRoleAssignments next');
        }
        if (isEnabledLegacy) {
          pushFinding('Service Principals', 'medium', s.displayName, 'Legacy SP — pre-Graph credentials, often skipped by modern auditing');
        }
        html += '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') + ' data-row-id="' + esc(s.id || '') + '" data-cat="sps">' +
          '<td><b>' + fmt(s.displayName) + '</b></td>' +
          '<td class="mono dim">' + esc((s.appId || '').slice(0, 8)) + (s.appId && s.appId.length > 8 ? '…' : '') + '</td>' +
          '<td class="dim">' + fmt(s.servicePrincipalType) + '</td>' +
          '<td>' + boolBadge(s.accountEnabled) + '</td>' +
          '<td class="dim">' + fmt(s.signInAudience) + '</td>' +
          '<td>' + replies + '</td>' +
          '<td class="dim">' + fmtDate(s.createdDateTime) + '</td></tr>';
      });
      document.getElementById('spsBody').innerHTML = html || emptyRow(7, 'No service principals returned.');
      renderInteresting();
      renderExternalApps();
      // The OAuth Grants tab's labelOrGuid lookups depend on this cache.
      // Re-render if it already has data so client / resource columns
      // flip from raw GUIDs to readable names.
      if (gOAuthGrantsData && gOAuthGrantsData.length) renderOAuthGrantsTable(gOAuthGrantsData);
    }
  });
}

/* ── Groups (Entra) ─────────────────────────────────────── */
async function runGroupsEnum() {
  return runGraphSection({
    endpoint:      '/api/entra/groups',
    selId:         'groupsTokenSel',
    btnId:         'groupsRunBtn',
    statusPrefix:  'groups',
    bodyId:        'groupsBody',
    renderFn: function(rows) {
      gGroupsData = rows;
      clearFindings('Groups');
      var ADMIN_RE = /admin|owner|root|global|priv/i;

      // Default sort: severity bucket high → low, alpha by displayName
      // within each. admin-pattern groups land as critical, dynamic and
      // public M365 as high.
      var sorted = sortBySeverity(rows, groupSev, 'displayName');

      var html = '';
      sorted.forEach(function(g) {
        var hasAdminName = ADMIN_RE.test(g.displayName || '') || ADMIN_RE.test(g.description || '');
        var isDynamic = Array.isArray(g.groupTypes) && g.groupTypes.indexOf('DynamicMembership') >= 0;
        var isUnified = Array.isArray(g.groupTypes) && g.groupTypes.indexOf('Unified') >= 0;
        var isPublicM365 = isUnified && g.visibility === 'Public';

        var rowCls = entraRowCls(groupSev(g));

        // Type column: "Dynamic" or "Assigned" — single keyword, all the
        // detail goes into Flags + Membership rule.
        var typeLabel = isDynamic ? 'Dynamic' : 'Assigned';

        // Flags column — pill badges, only show set flags so the row
        // reads like a checklist instead of a wall of empty cells.
        var flagsHtml = '';
        if (g.securityEnabled === true) flagsHtml += '<span class="entra-badge entra-badge-accent">security</span>';
        if (g.mailEnabled === true)     flagsHtml += '<span class="entra-badge entra-badge-accent">mail</span>';
        if (isUnified)                  flagsHtml += '<span class="entra-badge entra-badge-accent">m365</span>';
        if (isDynamic)                  flagsHtml += '<span class="entra-badge entra-badge-warn">dynamic</span>';
        if (g.visibility === 'Public')  flagsHtml += '<span class="entra-badge entra-badge-warn">public</span>';
        if (g.onPremisesSyncEnabled === true) flagsHtml += '<span class="entra-badge">synced</span>';
        if (!flagsHtml) flagsHtml = '<span class="dim small">—</span>';

        var ruleShort = g.membershipRule
          ? (g.membershipRule.length > 60 ? g.membershipRule.slice(0, 60) + '…' : g.membershipRule)
          : '<span class="dim small">—</span>';
        var ruleHtml = g.membershipRule
          ? '<span class="mono small" title="' + esc(g.membershipRule) + '">' + esc(ruleShort) + '</span>'
          : ruleShort;

        // Carry the membership rule + description so the Most Interesting
        // > Dynamic groups section can render three columns
        // (Display name / Membership rule / Description).
        var groupExtras = {
          displayName: g.displayName || '',
          membershipRule: g.membershipRule || '',
          description: g.description || '',
          isDynamic: isDynamic,
        };
        if (hasAdminName && isDynamic) {
          pushFinding('Groups', 'critical', g.displayName, 'Dynamic group with admin-pattern name — membership rule could be abused to join → inherit role grants', groupExtras);
        } else if (hasAdminName) {
          pushFinding('Groups', 'critical', g.displayName, 'Name/description matches admin pattern — likely high-privilege group', groupExtras);
        } else if (isDynamic) {
          pushFinding('Groups', 'high', g.displayName, 'Dynamic group — membership auto-resolves from attributes; control a source attribute → join the group', groupExtras);
        }
        if (isPublicM365) pushFinding('Groups', 'high', g.displayName, 'Public M365 group — joinable without approval', groupExtras);

        html += '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') + ' data-row-id="' + esc(g.id || '') + '" data-cat="groups">' +
          '<td><b>' + fmt(g.displayName) + '</b></td>' +
          '<td class="dim">' + esc(typeLabel) + '</td>' +
          '<td><span class="entra-badge-row">' + flagsHtml + '</span></td>' +
          '<td>' + ruleHtml + '</td>' +
          '<td class="dim small" title="' + esc(g.description || '') + '">' + (g.description ? esc(g.description.slice(0, 80)) + (g.description.length > 80 ? '…' : '') : '<span class="dim small">—</span>') + '</td></tr>';
      });
      document.getElementById('groupsBody').innerHTML = html || emptyRow(5, 'No groups returned.');
      renderInteresting();
      renderShadowAdmins();
    }
  });
}

/* ── Directory Roles (Entra) ────────────────────────────── */
async function runRolesEnum() {
  return runGraphSection({
    endpoint:      '/api/entra/roles',
    selId:         'rolesTokenSel',
    btnId:         'rolesRunBtn',
    statusPrefix:  'roles',
    bodyId:        'rolesBody',
    renderFn: function(rows) {
      gRolesData = rows;
      window.rolesByOid = {};
      var totalMembers = 0;
      var rolesWithMembers = 0;
      rows.forEach(function(r) {
        var tier0 = !!TIER0_ROLE_TEMPLATES[r.roleTemplateId];
        var memberCount = (r.members || []).length;
        if (memberCount) rolesWithMembers++;
        (r.members || []).forEach(function(m) {
          if (!m.id) return;
          totalMembers++;
          if (!window.rolesByOid[m.id]) window.rolesByOid[m.id] = [];
          window.rolesByOid[m.id].push({ name: r.displayName || '?', tier0: tier0 });
        });
      });
      // Dev Log: surface the cross-reference state so we can tell whether
      // the Risk/Roles columns staying empty is "no members" (token can't
      // list role members) vs "id mismatch" (users.id ≠ members.id).
      if (window.devLog) {
        var keys = Object.keys(window.rolesByOid);
        var sample = keys.slice(0, 3).map(function(k) {
          return k + ' → ' + (window.rolesByOid[k] || []).map(function(r) { return r.name; }).join(', ');
        }).join('\n');
        window.devLog.push('nav', 'roles → rolesByOid built',
          rows.length + ' roles · ' + rolesWithMembers + ' with members · ' +
          totalMembers + ' total assignments · ' + keys.length + ' principals\n' +
          (sample || '(no entries)'));
      }
      clearFindings('Directory Roles');
      if (gUsersData && gUsersData.length && typeof renderUsersTable === 'function') {
        renderUsersTable(gUsersData);
        if (window.devLog) {
          // Compare a few user ids against rolesByOid so we can tell
          // immediately whether the keys actually match.
          var match = 0, miss = 0;
          gUsersData.slice(0, 20).forEach(function(u) {
            if (window.rolesByOid[u.id]) match++; else miss++;
          });
          window.devLog.push('nav', 'roles → users cross-reference',
            'first 20 users: ' + match + ' matched a role, ' + miss + ' did not. ' +
            'gUsersData.length=' + gUsersData.length + ', rolesByOid keys=' + Object.keys(window.rolesByOid).length);
        }
      }
      rows = sortBySeverity(rows, roleSev, 'displayName');
      var html = '';
      rows.forEach(function(r) {
        var memberCount = (r.members || []).length;
        var isTier0 = !!TIER0_ROLE_TEMPLATES[r.roleTemplateId];
        // No default-role findings — being in a role isn't a finding by
        // itself. The user-side correlation (Users tab) already flags
        // guest/synced/dormant/disabled tier-0 holders. Role-level findings
        // are for tier-0 roles with surprising member *patterns* (SP members,
        // unusually high member count). Plain-vanilla "X is a Global Admin"
        // is just noise.
        var rowCls = entraRowCls(roleSev(r));
        if (isTier0) {
          var spMembers = (r.members || []).filter(function(m) {
            return (m['@odata.type'] || '').indexOf('servicePrincipal') >= 0;
          });
          if (spMembers.length) {
            spMembers.forEach(function(m) {
              pushFinding('Directory Roles', 'critical', m.displayName || m.appId || m.id,
                'Service Principal holds tier-0 role "' + (r.displayName || '?') + '" — non-human privileged identity; audit credential expiry');
            });
          }
          if (memberCount > 8) {
            pushFinding('Directory Roles', 'high', r.displayName,
              memberCount + ' members hold this tier-0 role — high-privilege blast radius; expected ≤ 5 per ops guidance');
          }
        }
        var members = (r.members || []).map(function(m) {
          var name = m.displayName || m.userPrincipalName || m.appId || m.id;
          var t = (m['@odata.type'] || '').split('.').pop();
          var kind = t === 'user' ? 'User'
            : t === 'servicePrincipal' ? 'SP'
            : t === 'group' ? 'Group'
            : t || '?';
          return '<div>' + esc(name) +
            ' <span class="badge badge-gray" style="font-size:10px">' + esc(kind) + '</span></div>';
        }).join('');
        if (!members) members = '<span style="color:var(--color-fg-dim)">no members</span>';
        var roleBadge = isTier0
          ? ' <span class="badge badge-red" style="font-size:9px">TIER 0</span>'
          : '';
        html += '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') + ' data-row-id="' + esc(r.id || '') + '" data-cat="roles">' +
          '<td><b>' + fmt(r.displayName) + '</b>' + roleBadge + '</td>' +
          '<td class="dim">' + fmt(r.description) + '</td>' +
          '<td style="white-space:normal">' + members + '</td></tr>';
      });
      document.getElementById('rolesBody').innerHTML = html || emptyRow(3, 'No activated directory roles returned.');
      renderInteresting();
    }
  });
}

/* ── Devices ────────────────────────────────────────────── */
async function runDevicesEnum() {
  return runGraphSection({
    endpoint:      '/api/graph/devices',
    selId:         'devicesTokenSel',
    btnId:         'devicesRunBtn',
    statusPrefix:  'devices',
    bodyId:        'devicesBody',
    renderFn: function(rows) {
      gDevicesData = rows;
      clearFindings('Devices');
      rows = sortBySeverity(rows, deviceSev, 'displayName');
      var html = '';
      rows.forEach(function(d) {
        var nonCompliant = d.isCompliant === false;
        var unmanaged    = d.isManaged === false;
        var rowCls = entraRowCls(deviceSev(d));
        if (nonCompliant) pushFinding('Devices', 'high', d.displayName, 'Non-compliant device with active directory presence — Intune policy violations + still trusted');
        html += '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') + ' data-row-id="' + esc(d.id || '') + '" data-cat="devices">' +
          '<td><b>' + fmt(d.displayName) + '</b></td>' +
          '<td class="dim">' + fmt(d.operatingSystem) + '</td>' +
          '<td class="dim">' + fmt(d.operatingSystemVersion) + '</td>' +
          '<td>' + boolBadge(d.isCompliant) + '</td>' +
          '<td>' + boolBadge(d.isManaged) + '</td>' +
          '<td class="dim">' + fmt(d.trustType) + '</td>' +
          '<td class="dim">' + fmtDate(d.approximateLastSignInDateTime) + '</td></tr>';
      });
      document.getElementById('devicesBody').innerHTML = html || emptyRow(7, 'No devices returned.');
      renderInteresting();
    }
  });
}

/* ── Applications ───────────────────────────────────────── */
async function runAppsEnum() {
  return runGraphSection({
    endpoint:      '/api/graph/applications',
    selId:         'appsTokenSel',
    btnId:         'appsRunBtn',
    statusPrefix:  'apps',
    bodyId:        'appsBody',
    renderFn: function(rows) {
      gAppsData = rows;
      clearFindings('Applications');
      rows = sortBySeverity(rows, appSev, 'displayName');
      var html = '';
      rows.forEach(function(a) {
        var aud = a.signInAudience || '';
        var multi  = aud === 'AzureADMultipleOrgs';
        var msAcct = aud === 'AzureADandPersonalMicrosoftAccount';
        var dangerous = appDangerousPerms(a);
        // Dangerous Graph application permissions trump audience for row
        // tint — any app with these owns the directory if granted, no
        // matter what audience it's targeted at.
        var sev = dangerous.length ? 'critical' : appSev(a);
        var rowCls = entraRowCls(sev);
        var appExtras = {
          displayName: a.displayName || '',
          dangerousPerms: dangerous,
          publisher: a.publisherDomain || '',
        };
        if (dangerous.length) {
          // Standard pattern: this finding lights up the dedicated
          // "Apps with dangerous permissions" section AND feeds Shadow
          // Admins (any owner / added credential becomes a shadow admin).
          pushFinding('Applications', 'critical', a.displayName,
            'Declares dangerous Graph application permission(s): ' +
            dangerous.slice(0, 3).join(', ') +
            (dangerous.length > 3 ? ' (+' + (dangerous.length - 3) + ' more)' : ''),
            appExtras);
        } else if (msAcct) {
          pushFinding('Applications', 'critical', a.displayName,
            'App accepts personal Microsoft accounts (signInAudience = AzureADandPersonalMicrosoftAccount)', appExtras);
        } else if (multi) {
          pushFinding('Applications', 'high', a.displayName,
            'Multi-tenant app registration — usable from any tenant', appExtras);
        }
        var audBadge = msAcct
          ? '<span class="badge badge-red">' + esc(aud) + '</span>'
          : multi
            ? '<span class="badge badge-yellow">' + esc(aud) + '</span>'
            : fmt(aud);
        // Dangerous perms get their own visible badge row on the main
        // Apps table so the operator doesn't have to jump to Most
        // Interesting to see what's wrong.
        var dangerBadge = dangerous.length
          ? ' <span class="entra-badge entra-badge-danger" title="' + esc(dangerous.join(', ')) + '">' +
              dangerous.length + ' dangerous perm' + (dangerous.length === 1 ? '' : 's') +
            '</span>'
          : '';
        html += '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') + ' data-row-id="' + esc(a.id || '') + '" data-cat="applications">' +
          '<td><b>' + fmt(a.displayName) + '</b>' + dangerBadge + '</td>' +
          '<td class="mono dim">' + esc((a.appId || '').slice(0, 8)) + (a.appId && a.appId.length > 8 ? '…' : '') + '</td>' +
          '<td>' + audBadge + '</td>' +
          '<td class="dim">' + fmt(a.publisherDomain) + '</td>' +
          '<td class="dim">' + fmtDate(a.createdDateTime) + '</td></tr>';
      });
      document.getElementById('appsBody').innerHTML = html || emptyRow(5, 'No applications returned.');
      renderInteresting();
      renderShadowAdmins();
    }
  });
}

/* ── Conditional Access Policies ───────────────────────── */
async function runCapsEnum() {
  return runGraphSection({
    endpoint:      '/api/graph/caps',
    selId:         'capsTokenSel',
    btnId:         'capsRunBtn',
    statusPrefix:  'caps',
    bodyId:        'capsBody',
    renderFn: function(rows) {
      gCapsData = rows;
      clearFindings('Conditional Access');
      var html = '';
      rows = sortBySeverity(rows, capSev, 'displayName');
      rows.forEach(function(p) {
        var disabled  = p.state === 'disabled';
        var reportOnly = p.state === 'enabledForReportingButNotEnforced';
        var rowCls = entraRowCls(capSev(p));
        if (disabled) pushFinding('Conditional Access', 'critical', p.displayName, 'CAP is disabled — no enforcement, attacker bypasses the control entirely');
        else if (reportOnly) pushFinding('Conditional Access', 'high', p.displayName, 'CAP is report-only — logs but does not block');
        var state = p.state === 'enabled'
          ? '<span class="badge badge-green">Enabled</span>'
          : reportOnly
            ? '<span class="badge badge-yellow">Report-only</span>'
            : '<span class="badge badge-red">' + esc(p.state||'disabled') + '</span>';
        var incUsers = (p.conditions && p.conditions.users && p.conditions.users.includeUsers)
          ? p.conditions.users.includeUsers.join(', ') : '—';
        var incApps = (p.conditions && p.conditions.applications && p.conditions.applications.includeApplications)
          ? p.conditions.applications.includeApplications.join(', ') : '—';
        var grant = (p.grantControls && p.grantControls.builtInControls)
          ? p.grantControls.builtInControls.join(', ') : '—';
        html += '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') + ' data-row-id="' + esc(p.id || '') + '" data-cat="caps">' +
          '<td><b>' + fmt(p.displayName) + '</b></td>' +
          '<td>' + state + '</td>' +
          '<td class="dim" style="max-width:160px">' + esc(incUsers.substring(0,80)) + '</td>' +
          '<td class="dim" style="max-width:160px">' + esc(incApps.substring(0,80)) + '</td>' +
          '<td class="dim">' + esc(grant) + '</td>' +
          '<td class="dim">' + fmtDate(p.createdDateTime) + '</td></tr>';
      });
      document.getElementById('capsBody').innerHTML = html || emptyRow(6, 'No policies returned.');
      renderInteresting();
    }
  });
}

/* ── Admin Units (Entra) ────────────────────────────────── */
var gAdminUnitsData = [];
async function runAdminUnitsEnum() {
  return runGraphSection({
    endpoint:     '/api/entra/admin-units',
    statusPrefix: 'adminunits',
    bodyId:       'adminunitsBody',
    renderFn: function(rows) {
      gAdminUnitsData = rows;
      rows = sortBySeverity(rows, adminUnitSev, 'displayName');
      var html = '';
      rows.forEach(function(u) {
        var rowCls = entraRowCls(adminUnitSev(u));
        var type = u.membershipType === 'Dynamic' ? 'Dynamic' : 'Assigned';
        var ruleShort = u.membershipRule
          ? (u.membershipRule.length > 60 ? u.membershipRule.slice(0, 60) + '…' : u.membershipRule)
          : '';
        var ruleCell = u.membershipRule
          ? '<span class="mono small" title="' + esc(u.membershipRule) + '">' + esc(ruleShort) + '</span>'
          : '<span class="dim">—</span>';
        var visBadge = u.visibility === 'HiddenMembership'
          ? '<span class="entra-badge entra-badge-warn">hidden</span>'
          : esc(u.visibility || '—');
        html += '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') + ' data-row-id="' + esc(u.id || '') + '" data-cat="adminunits">' +
          '<td><b>' + fmt(u.displayName) + '</b></td>' +
          '<td class="dim">' + esc(type) + '</td>' +
          '<td>' + visBadge + '</td>' +
          '<td>' + ruleCell + '</td>' +
          '<td class="dim">' + fmt(u.description) + '</td></tr>';
      });
      document.getElementById('adminunitsBody').innerHTML = html || emptyRow(5, 'No administrative units returned.');
      var cnt = document.getElementById('adminunitsCount'); if (cnt) cnt.textContent = rows.length;
      var res = document.getElementById('adminunitsResults'); if (res) res.textContent = rows.length + ' results';
    }
  });
}

/* ── OAuth2 Grants (Entra) ──────────────────────────────── */
var gOAuthGrantsData = [];

// Extracted so other renderFns can re-fire it after SP/User caches land —
// the labelOrGuid() lookups depend on gSpsData / gUsersData, so if OAuth
// Grants renders before those finish, every cell shows a raw GUID. The
// SPs + Users renderFns now call this on completion to re-resolve names.
function renderOAuthGrantsTable(rows) {
  if (!rows) return;
  gOAuthGrantsData = rows;
  clearFindings('OAuth2 Grants');
  rows = sortBySeverity(rows, oauthGrantSev, 'scope');
  var html = '';
  rows.forEach(function(g) {
    var sev = oauthGrantSev(g);
    var rowCls = entraRowCls(sev);
    var consent = g.consentType === 'AllPrincipals'
      ? '<span class="entra-badge entra-badge-danger">all principals</span>'
      : '<span class="entra-badge">' + esc(g.consentType || '—') + '</span>';
    var clientName = (typeof spNameById === 'function' && spNameById(g.clientId)) || g.clientId;
    if (sev === 'critical') {
      pushFinding('OAuth2 Grants', 'critical', clientName,
        'AllPrincipals grant of ' + (g.scope || '').slice(0, 60) + ' — tenant-wide dangerous scope',
        { rawGrant: g });
    } else if (sev === 'high') {
      pushFinding('OAuth2 Grants', 'high', clientName,
        'Dangerous scope: ' + (g.scope || '').slice(0, 60),
        { rawGrant: g });
    }
    var scopeShort = (g.scope || '').length > 90 ? (g.scope || '').slice(0, 90) + '…' : (g.scope || '—');
    var clientLabel    = labelOrGuid(g.clientId);
    var resourceLabel  = labelOrGuid(g.resourceId);
    var principalLabel2 = g.consentType === 'AllPrincipals'
      ? '<span class="dim">all principals</span>'
      : labelOrGuid(g.principalId);
    html += '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') + '>' +
      '<td>' + consent + '</td>' +
      '<td>' + clientLabel + '</td>' +
      '<td>' + resourceLabel + '</td>' +
      '<td><span class="mono small" title="' + esc(g.scope || '') + '">' + esc(scopeShort) + '</span></td>' +
      '<td>' + principalLabel2 + '</td></tr>';
  });
  var body = document.getElementById('oauthgrantsBody');
  if (body) body.innerHTML = html || emptyRow(5, 'No OAuth2 grants returned.');
  renderInteresting();
  renderShadowAdmins();
}

async function runOAuthGrantsEnum() {
  return runGraphSection({
    endpoint:     '/api/entra/oauth-grants',
    statusPrefix: 'oauthgrants',
    bodyId:       'oauthgrantsBody',
    renderFn:     renderOAuthGrantsTable,
  });
}

/* ── Tenant Policy (Entra) ──────────────────────────────── */
var gTenantPolicyData = null;
async function runTenantPolicyEnum() {
  return runGraphSection({
    endpoint:     '/api/entra/tenant-policy',
    statusPrefix: 'tenantpolicy',
    bodyId:       'tenantpolicyBody',
    renderFn: function(p) {
      // /policies/authorizationPolicy returns a single object, not an
      // array. runGraphSection assumes array, so it wraps single objects in
      // an empty array via Array.isArray check — we get rows=[] and the
      // server response in the parsed JSON via re-fetch... actually simpler:
      // accept whatever shape and handle both.
      var policy = Array.isArray(p) ? (p[0] || {}) : (p || {});
      gTenantPolicyData = policy;
      var body = document.getElementById('tenantpolicyBody');
      if (!body) return;
      var perms = policy.defaultUserRolePermissions || {};
      function row(label, val, dangerWhen) {
        var v = val;
        if (v === true) v = 'true';
        else if (v === false) v = 'false';
        else if (v === null || v === undefined || v === '') v = '<span class="dim">—</span>';
        var sev = (dangerWhen && val === dangerWhen) ? 'critical'
                : (dangerWhen === 'truthy' && val) ? 'high' : '';
        var cls = sev ? 'entra-' + sev : '';
        return '<tr' + (cls ? ' class="' + cls + '"' : '') + '>' +
          '<td><b>' + esc(label) + '</b></td>' +
          '<td>' + v + '</td></tr>';
      }
      var html = '<div class="tbl-wrap entra-table-wrap"><table>' +
        '<thead><tr><th style="width:280px">Setting</th><th>Value</th></tr></thead><tbody>' +
        row('Allow invites from', policy.allowInvitesFrom, 'everyone') +
        row('Allow email-verified self-join', policy.allowEmailVerifiedUsersToJoinOrganization, true) +
        row('Allow email-based subscriptions', policy.allowedToSignUpEmailBasedSubscriptions, true) +
        row('SSPR enabled', policy.allowedToUseSSPR, false) +
        row('MSOL PowerShell blocked', policy.blockMsolPowerShell, false) +
        row('Default users can create apps', perms.allowedToCreateApps, true) +
        row('Default users can create security groups', perms.allowedToCreateSecurityGroups, true) +
        row('Default users can create tenants', perms.allowedToCreateTenants, true) +
        row('Default users can read other users', perms.allowedToReadOtherUsers, false) +
        row('Default users read BitLocker keys (own devices)', perms.allowedToReadBitlockerKeysForOwnedDevice, true) +
        row('Guest user role id', policy.guestUserRoleId) +
        '</tbody></table></div>';
      body.innerHTML = html;
    }
  });
}

/* ── Graph App-Role Grants → SPs with dangerous perms ─────
   Queries /servicePrincipals/{microsoft-graph-sp}/appRoleAssignedTo
   ONCE and gets every SP in the tenant that has been granted an
   app-permission role on Graph. We group by principalId, filter against
   DANGEROUS_APP_PERMS, and surface the resulting "Service Principals
   with dangerous permissions" section in Most Interesting + Shadow
   Admins. These are the SPs that are *actually* shadow admins (consented
   in this tenant) — distinct from the application-registration view
   which lists what apps have *declared* they want. */
var gGraphGrantsData = [];
async function runGraphAppRoleGrantsEnum() {
  return runGraphSection({
    endpoint:     '/api/entra/graph-app-role-grants',
    statusPrefix: 'graphgrants',
    bodyId:       null, // no tab UI for the raw grants — they feed Most Interesting + Shadow Admins
    renderFn: function(rows) {
      gGraphGrantsData = rows || [];
      clearFindings('SP Dangerous Perms');
      // Group dangerous grants by principal SP.
      var bySP = {};
      gGraphGrantsData.forEach(function(g) {
        var name = DANGEROUS_APP_PERMS[g.appRoleId];
        if (!name) return;
        var key = g.principalId;
        if (!bySP[key]) {
          bySP[key] = {
            principalId:   g.principalId,
            displayName:   g.principalDisplayName || '',
            principalType: g.principalType || '',
            perms:         [],
          };
        }
        bySP[key].perms.push(name);
      });
      Object.keys(bySP).forEach(function(k) {
        var sp = bySP[k];
        // Try to enrich publisher from gSpsData (publisherDomain isn't on
        // the appRoleAssignment payload).
        var match = (gSpsData || []).find(function(s) { return s.id === sp.principalId; });
        var publisher = match ? (match.publisherDomain || match.appOwnerOrganizationId || '') : '';
        pushFinding('SP Dangerous Perms', 'critical', sp.displayName || sp.principalId,
          'Granted ' + sp.perms.length + ' dangerous Graph permission(s): ' +
          sp.perms.slice(0, 3).join(', ') +
          (sp.perms.length > 3 ? ' (+' + (sp.perms.length - 3) + ' more)' : ''),
          {
            displayName: sp.displayName,
            principalId: sp.principalId,
            principalType: sp.principalType,
            dangerousPerms: sp.perms,
            publisher: publisher,
          });
      });
      renderInteresting();
      renderShadowAdmins();
    }
  });
}

/* ── Group Owners (Entra) ───────────────────────────────── */
var gGroupOwnersData = [];
async function runGroupOwnersEnum() {
  return runGraphSection({
    endpoint:     '/api/entra/group-owners',
    statusPrefix: 'groupowners',
    bodyId:       'groupownersBody',
    renderFn: function(rows) {
      gGroupOwnersData = rows;
      // Sort by owner-count desc, then alpha. No bucket — these groups are
      // pre-filtered by the backend to high-signal only.
      rows = rows.slice().sort(function(a, b) {
        var ac = (a.owners || []).length, bc = (b.owners || []).length;
        if (ac !== bc) return bc - ac;
        return (a.displayName || '').localeCompare(b.displayName || '');
      });
      var html = '';
      rows.forEach(function(g) {
        var isDynamic = Array.isArray(g.groupTypes) && g.groupTypes.indexOf('DynamicMembership') >= 0;
        var ownersHtml = (g.owners || []).length
          ? g.owners.map(function(o) {
              var t = (o['@odata.type'] || '').split('.').pop();
              var badgeCls = /servicePrincipal/i.test(t) ? 'entra-badge-warn' : 'entra-badge-accent';
              var label = o.displayName || o.userPrincipalName || o.appId || o.id;
              return '<span class="entra-badge ' + badgeCls + '" title="' + esc(o.id || '') + '">' + esc(label) + '</span>';
            }).join(' ')
          : '<span class="dim">—</span>';
        html += '<tr>' +
          '<td><b>' + fmt(g.displayName) + '</b></td>' +
          '<td class="dim">' + (isDynamic ? 'Dynamic' : 'Assigned') + '</td>' +
          '<td><span class="entra-badge-row">' + ownersHtml + '</span></td></tr>';
      });
      document.getElementById('groupownersBody').innerHTML = html || emptyRow(3, 'No high-signal groups had owners returned.');
      var cnt = document.getElementById('groupownersCount'); if (cnt) cnt.textContent = rows.length;
      var res = document.getElementById('groupownersResults'); if (res) res.textContent = rows.length + ' results';
      renderShadowAdmins();
    }
  });
}

/* ── External Apps (frontend filter of SPs) ─────────────── */
var gSpsData = []; // populated by runSpsEnum so this view doesn't need its own fetch.

function renderExternalApps() {
  var body = document.getElementById('externalappsBody');
  if (!body) return;
  var MS_TENANT = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a';
  var external = (gSpsData || []).filter(function(s) {
    return s.appOwnerOrganizationId && s.appOwnerOrganizationId !== MS_TENANT;
  });
  external = sortBySeverity(external, externalAppSev, 'displayName');
  var html = '';
  external.forEach(function(s) {
    var rowCls = entraRowCls(externalAppSev(s));
    html += '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') + '>' +
      '<td><b>' + fmt(s.displayName) + '</b></td>' +
      '<td class="mono dim">' + esc((s.appId || '').slice(0, 8)) + (s.appId && s.appId.length > 8 ? '…' : '') + '</td>' +
      '<td class="dim">' + fmt(s.signInAudience) + '</td>' +
      '<td class="mono dim">' + esc((s.appOwnerOrganizationId || '').slice(0, 8)) + (s.appOwnerOrganizationId && s.appOwnerOrganizationId.length > 8 ? '…' : '') + '</td>' +
      '<td class="dim">' + fmt(s.servicePrincipalType) + '</td>' +
      '<td class="dim">' + fmtDate(s.createdDateTime) + '</td></tr>';
  });
  body.innerHTML = html || emptyRow(6, 'No external SPs (run Service Principals enumeration first).');
  var cnt = document.getElementById('externalappsCount'); if (cnt) cnt.textContent = external.length;
  var res = document.getElementById('externalappsResults'); if (res) res.textContent = external.length + ' results';
}

/* ── Shadow Admins (composite, frontend) ────────────────── */
function renderShadowAdmins() {
  var body = document.getElementById('shadowadminsBody');
  if (!body) return;
  var rows = [];

  // Dynamic groups whose membership rule references admin attributes.
  (gFindings['Groups'] || []).forEach(function(f) {
    if (!f.isDynamic) return;
    var rule = f.membershipRule || '';
    if (!/admin|priv|role|owner|root|global/i.test(rule + ' ' + (f.displayName || ''))) return;
    rows.push({
      kind: 'dynamic_group',
      principal: f.displayName || f.name,
      capability: rule || '—',
      why: 'membership rule references role/admin attributes',
      sev: 'critical',
    });
  });

  // Owners of admin-pattern or dynamic groups — any owner can mint members
  // or add credentials, so they're effectively admins of that group's scope.
  (gGroupOwnersData || []).forEach(function(g) {
    if (!(g.owners || []).length) return;
    g.owners.forEach(function(o) {
      var t = (o['@odata.type'] || '').split('.').pop();
      var kind = /servicePrincipal/i.test(t) ? 'application' : 'user';
      rows.push({
        kind: kind,
        principal: o.displayName || o.userPrincipalName || o.appId || o.id,
        capability: 'owns "' + (g.displayName || g.groupId) + '"',
        why: 'can mint members + add credentials → group-scoped admin path',
        sev: 'high',
      });
    });
  });

  // SPs holding tier-0 directory roles (already pushed as Directory Roles
  // critical findings by runRolesEnum).
  (gFindings['Directory Roles'] || []).forEach(function(f) {
    if (f.severity !== 'critical') return;
    if (!/Service Principal holds/i.test(f.why || '')) return;
    rows.push({
      kind: 'application',
      principal: f.name,
      capability: f.why,
      why: 'non-human privileged identity — audit credential expiry',
      sev: 'critical',
    });
  });

  // AllPrincipals OAuth grants of dangerous scopes.
  (gFindings['OAuth2 Grants'] || []).forEach(function(f) {
    if (f.severity !== 'critical') return;
    rows.push({
      kind: 'oauth_grant',
      principal: f.name,
      capability: f.why,
      why: 'tenant-wide consent → every user inherits the surface',
      sev: 'critical',
    });
  });

  rows.sort(function(a, b) {
    var as = ENTRA_SEV_ORDER[a.sev], bs = ENTRA_SEV_ORDER[b.sev];
    if (as !== bs) return as - bs;
    return (a.principal || '').localeCompare(b.principal || '');
  });

  var html = '';
  rows.forEach(function(r) {
    var rowCls = entraRowCls(r.sev);
    var capShort = r.capability && r.capability.length > 80 ? r.capability.slice(0, 80) + '…' : (r.capability || '—');
    html += '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') + '>' +
      '<td><span class="entra-badge entra-badge-warn">' + esc(r.kind) + '</span></td>' +
      '<td><b>' + esc(r.principal) + '</b></td>' +
      '<td><span class="mono small" title="' + esc(r.capability || '') + '">' + esc(capShort) + '</span></td>' +
      '<td class="dim">' + esc(r.why) + '</td></tr>';
  });
  body.innerHTML = html || emptyRow(4, 'No shadow-admin paths yet — enumerate Groups / Group Owners / Directory Roles / OAuth Grants.');
  var cnt = document.getElementById('shadowadminsCount'); if (cnt) cnt.textContent = rows.length;
  var res = document.getElementById('shadowadminsResults'); if (res) res.textContent = rows.length + ' results';
}

/* ── OneDrive ───────────────────────────────────────────── */
document.getElementById('onedriveRunBtn').addEventListener('click', function() {
  runGraphSection({
    endpoint:      '/api/graph/onedrive',
    selId:         'onedriveTokenSel',
    btnId:         'onedriveRunBtn',
    statusPrefix:  'onedrive',
    bodyId:        'onedriveBody',
    renderFn: function(rows) {
      var html = '';
      rows.forEach(function(f) {
        var type = f.folder ? '<span class="badge badge-blue">Folder</span>' : '<span class="badge badge-gray">File</span>';
        var tokenId = window.azpToken.getActiveId();
        var view = f.webUrl
          ? '<a class="tbl-link" href="' + esc(f.webUrl) + '" target="_blank" rel="noopener noreferrer">View</a>'
          : '—';
        var dl = (!f.folder && f.id)
          ? '<a class="tbl-link" href="/api/graph/onedrive/download?tokenId=' + encodeURIComponent(tokenId) + '&itemId=' + encodeURIComponent(f.id) + '">Download</a>'
          : '—';
        html += '<tr>' +
          '<td>' + fmt(f.name) + '</td>' +
          '<td>' + type + '</td>' +
          '<td>' + fmtSize(f.size) + '</td>' +
          '<td>' + fmtDate(f.lastModifiedDateTime) + '</td>' +
          '<td>' + view + '</td>' +
          '<td>' + dl + '</td></tr>';
      });
      document.getElementById('onedriveBody').innerHTML = html || emptyRow(6, 'No files returned.');
    }
  });
});

/* ══ CERT AUTH (Lateral Movement) ══ */
var _certAccessToken = '';

window.certScopePresetChange = function() {
  var val = document.getElementById('certScopePreset').value;
  document.getElementById('certCustomScopeField').style.display = val === 'custom' ? '' : 'none';
  certUpdateCommands();
};

window.certCopyToken = function() {
  if (_certAccessToken) {
    copyWithFeedback(_certAccessToken, 'Access token');
  }
};

window.copyCertCmd = function(id) {
  var text = document.getElementById(id).textContent;
  copyWithFeedback(text, 'Command');
};

function certUpdateCommands() {
  var pfxFile  = document.getElementById('certPfxFile').files[0];
  var pfxPath  = pfxFile ? pfxFile.name : '/path/to/certificate.pfx';
  var clientId = document.getElementById('certClientId').value.trim() || '<ClientId>';
  var tenantId = document.getElementById('certTenantId').value.trim() || '<TenantId>';
  var scopePreset = document.getElementById('certScopePreset').value;
  var scope = scopePreset === 'custom'
    ? (document.getElementById('certCustomScope').value.trim() || '<scope>')
    : scopePreset;

  document.getElementById('cmdMgGraph').textContent =
    '$PfxPath  = "' + pfxPath + '"\n' +
    '$ClientId = "' + clientId + '"\n' +
    '$TenantId = "' + tenantId + '"\n' +
    '\n' +
    '$AppCertificate = Get-PfxCertificate -FilePath $PfxPath\n' +
    'Connect-MgGraph -Certificate $AppCertificate -ClientId $ClientId -TenantId $TenantId';

  document.getElementById('cmdAzAccount').textContent =
    '$PfxPath     = "' + pfxPath + '"\n' +
    '$ClientId    = "' + clientId + '"\n' +
    '$TenantId    = "' + tenantId + '"\n' +
    '$Certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($PfxPath)\n' +
    '\n' +
    'Connect-AzAccount -ServicePrincipal `\n' +
    '    -TenantId     $TenantId `\n' +
    '    -ApplicationId $ClientId `\n' +
    '    -CertificateThumbprint $Certificate.Thumbprint';

  document.getElementById('cmdRawRest').textContent =
    '$PfxPath  = "' + pfxPath + '"\n' +
    '$ClientId = "' + clientId + '"\n' +
    '$TenantId = "' + tenantId + '"\n' +
    '$Scope    = "' + scope + '"\n' +
    '\n' +
    '# Load certificate and build signed JWT assertion\n' +
    '$Cert    = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($PfxPath)\n' +
    '$Now     = [int][double]::Parse((Get-Date -UFormat %s))\n' +
    '$Aud     = "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token"\n' +
    '$Header  = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(\'{"alg":"RS256","typ":"JWT","x5t":"\' + [Convert]::ToBase64String($Cert.GetCertHash()) + \'"}\')) -replace \'/\'\n' +
    '$Payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(\'{"aud":"\' + $Aud + \'","exp":\' + ($Now+600) + \',"iss":"\' + $ClientId + \'","sub":"\' + $ClientId + \'","nbf":\' + $Now + \'}\')) -replace \'/\'\n' +
    '$RSA     = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)\n' +
    '$Sig     = [Convert]::ToBase64String($RSA.SignData([Text.Encoding]::UTF8.GetBytes("$Header.$Payload"), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)) -replace \'/\'\n' +
    '$Assertion = "$Header.$Payload.$Sig"\n' +
    '\n' +
    '# Exchange assertion for access token\n' +
    '$Body = @{\n' +
    '    client_id             = $ClientId\n' +
    '    client_assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"\n' +
    '    client_assertion      = $Assertion\n' +
    '    grant_type            = "client_credentials"\n' +
    '    scope                 = $Scope\n' +
    '}\n' +
    '$Token = Invoke-RestMethod -Method POST -Uri $Aud -Body $Body\n' +
    '$Token.access_token';
}

// Wire up live update on all relevant inputs.
['certPfxFile','certClientId','certTenantId','certCustomScope'].forEach(function(id) {
  var el = document.getElementById(id);
  if (el) el.addEventListener(id === 'certPfxFile' ? 'change' : 'input', certUpdateCommands);
});
certUpdateCommands(); // initial render

document.getElementById('certForm').addEventListener('submit', async function(e) {
  e.preventDefault();
  var pfxFile = document.getElementById('certPfxFile').files[0];
  if (!pfxFile) { toast('Please select a PFX file.', 'warn'); return; }

  var clientId = document.getElementById('certClientId').value.trim();
  var tenantId = document.getElementById('certTenantId').value.trim();
  if (!clientId || !tenantId) { toast('Client ID and Tenant ID are required.', 'warn'); return; }

  var scopePreset = document.getElementById('certScopePreset').value;
  var scope = scopePreset === 'custom'
    ? document.getElementById('certCustomScope').value.trim()
    : scopePreset;
  if (!scope) { toast('Please select or enter a scope.', 'warn'); return; }

  var fd = new FormData();
  fd.append('pfxFile',      pfxFile);
  fd.append('pfxPassword',  document.getElementById('certPfxPassword').value);
  fd.append('clientId',     clientId);
  fd.append('tenantId',     tenantId);
  fd.append('scope',        scope);
  fd.append('label',        document.getElementById('certLabel').value.trim());

  var btn = document.getElementById('certAuthBtn');
  btn.disabled = true;
  showStatus('cert', 'running', 'Authenticating\u2026');
  document.getElementById('certResultCard').style.display = 'none';

  try {
    var r = await fetch('/api/lateral/cert-auth', { method: 'POST', body: fd });
    var data = await r.json();
    if (!r.ok) { throw new Error(data.error || r.statusText); }

    _certAccessToken = data.accessToken || '';
    var mins = Math.round((data.expiresIn || 3600) / 60);
    document.getElementById('certAccessTokenBox').textContent =
      _certAccessToken.substring(0, 200) + (_certAccessToken.length > 200 ? '\u2026' : '');
    document.getElementById('certExpiresIn').textContent = mins + ' minutes';
    document.getElementById('certResultLabel').textContent = data.label || '';
    document.getElementById('certResultCard').style.display = '';
    showStatus('cert', 'done', '\u2713 Token saved \u2014 ' + (data.label || ''));
    loadTokens();
  } catch(err) {
    showStatus('cert', 'error', '\u2717 ' + err.message);
  }
  btn.disabled = false;
});

/* ════════════════════════════════════════════════════════════════════
   FOCI EXCHANGE
   ════════════════════════════════════════════════════════════════════ */
var _fociAccessToken = '';
var _fociTokenId = '';

document.getElementById('fociClientId').addEventListener('change', function() {
  document.getElementById('fociCustomClientIdField').style.display =
    this.value === 'custom' ? '' : 'none';
});

window.fociScopePresetChange = function() {
  var val = document.getElementById('fociScopePreset').value;
  document.getElementById('fociCustomScopeField').style.display = val === 'custom' ? '' : 'none';
};

window.fociCopyToken = function() {
  if (_fociAccessToken) copyWithFeedback(_fociAccessToken, 'Access token');
};

document.getElementById('fociForm').addEventListener('submit', async function(e) {
  e.preventDefault();
  var tokenId = jwtSelectedId;
  if (!tokenId) { toast('Pick a token in the list on the left to use as source.', 'warn'); return; }

  var clientId = document.getElementById('fociClientId').value === 'custom'
    ? document.getElementById('fociCustomClientId').value.trim()
    : document.getElementById('fociClientId').value;
  if (!clientId) { toast('Please provide a client ID.', 'warn'); return; }

  var scope = document.getElementById('fociScopePreset').value === 'custom'
    ? document.getElementById('fociCustomScope').value.trim()
    : document.getElementById('fociScopePreset').value;
  if (!scope) { toast('Please provide a scope.', 'warn'); return; }

  var label = document.getElementById('fociLabel').value.trim();

  var btn = document.getElementById('fociExchangeBtn');
  btn.disabled = true;
  showStatus('foci', 'running', 'Exchanging token\u2026');
  document.getElementById('fociResultCard').style.display = 'none';

  try {
    var r = await fetch('/api/foci/exchange', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({tokenId: tokenId, clientId: clientId, scope: scope, label: label}),
    });
    var data = await r.json();
    if (!r.ok) { throw new Error(data.error || r.statusText); }

    _fociAccessToken = data.accessToken || '';
    _fociTokenId     = data.tokenId    || '';
    var mins = Math.round((data.expiresIn || 3600) / 60);
    document.getElementById('fociAccessTokenBox').textContent = _fociAccessToken.substring(0, 200) + (
      _fociAccessToken.length > 200 ? '\u2026' : '');
    document.getElementById('fociExpiresIn').textContent = mins + ' min';
    document.getElementById('fociResultCard').style.display = '';
    showStatus('foci', 'done', '\u2713 Token saved \u2014 label: ' + (data.label || label || 'auto'));
    await loadTokens(); // refresh stored-token lists
  } catch(err) {
    showStatus('foci', 'error', '\u2717 ' + err.message);
  }
  btn.disabled = false;
});

// Wire the result card's "Set Active" button \u2014 sets the new token as
// the global active and selects it in the left rail so the user can
// jump straight to using it.
document.addEventListener('DOMContentLoaded', function() {
  var useBtn = document.getElementById('fociUseTokenBtn');
  if (useBtn) {
    useBtn.addEventListener('click', function() {
      if (!_fociTokenId) return;
      doSetActive(_fociTokenId);
      doSelectTokenRow(_fociTokenId);
      document.getElementById('fociResultCard').style.display = 'none';
    });
  }

  /* ── Save Operator Notes (Info pane) ─────────────────── */
  var notesSaveBtn = document.getElementById('tokenNotesSaveBtn');
  if (notesSaveBtn) {
    notesSaveBtn.addEventListener('click', async function() {
      if (!jwtSelectedId) return;
      var field  = document.getElementById('tokenNotesField');
      var status = document.getElementById('tokenNotesStatus');
      var notes  = field ? field.value : '';
      var id = jwtSelectedId;
      notesSaveBtn.disabled = true;
      if (status) status.textContent = 'saving…';
      try {
        var r = await fetch('/api/tokens/' + encodeURIComponent(id) + '/notes', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({ notes: notes }),
        });
        if (!r.ok) throw new Error(await r.text());
        // Update local cache so subsequent renders see the fresh value
        // without a roundtrip through loadTokens.
        var cached = storedTokens.find(function(x) { return x.id === id; });
        if (cached) cached.notes = notes;
        if (status) {
          status.textContent = '✓ saved';
          setTimeout(function() {
            if (status.textContent === '✓ saved') status.textContent = '';
          }, 2200);
        }
      } catch (err) {
        if (status) status.textContent = '✗ ' + (err.message || 'save failed');
      }
      notesSaveBtn.disabled = false;
    });
  }
});

/* ════════════════════════════════════════════════════════════════════
   LOGIC APPS ENUMERATION
   ════════════════════════════════════════════════════════════════════ */
/* Logic Apps severity. Follows the contract's 5-bucket model:
   - critical: enabled + a recent run had a high-signal finding (only known
               once the user expands a row, then the row gets upgraded).
   - high:     enabled + managed identity attached  (privesc surface — code
               paths can mint tokens for the assigned identity).
   - medium:   enabled + public trigger (HTTP / webhook).
   - low:      disabled.
   - none:     rest.
   _hasFindings is populated lazily by the action fetcher when the operator
   expands a run row; subsequent re-renders pick the upgrade up. */
function logicAppSev(la) {
  if (!la) return 'none';
  var enabled = (la.state || '').toLowerCase() === 'enabled';
  if (!enabled) return 'low';
  if (la._hasFindings)        return 'critical';
  if (la.managedIdentityType) return 'high';
  if (la.hasPublicTrigger)    return 'medium';
  return 'none';
}

/* High-signal categories from logicapps.ScanForSensitiveData. Tenant IDs /
   App IDs / Usernames are often public metadata embedded in workflow
   definitions, so they're recorded but skipped from the critical-bucket
   upgrade + Most Interesting. Only credentials an attacker can reuse for
   impersonation get top billing. */
var LA_HIGH_SIGNAL_FINDINGS = {
  'API Key': true,
  'Password / Secret': true,
  'Bearer Token': true,
  'Connection String': true,
};

(function initLogicApps() {
  var tbody      = document.getElementById('logicappsTbody');
  var countBadge = document.getElementById('logicappsCount');
  var btn        = document.getElementById('logicappsRunBtn');

  /* Caches keep us from re-fetching when the user collapses + re-expands.
     gLogicAppsData is the source of truth (module-global; downloadEntra +
     entraDetailFor read it). Per-app run / per-run action caches are kept
     inside the IIFE — nothing else needs them. */
  var runsCacheByApp    = {};
  var actionsCacheByRun = {};

  function stateBadge(s) {
    if (!s) return '<span class="entra-badge">Unknown</span>';
    var sl = s.toLowerCase();
    if (sl === 'enabled')  return '<span class="entra-badge entra-badge-ok">Enabled</span>';
    if (sl === 'disabled') return '<span class="entra-badge">Disabled</span>';
    return '<span class="entra-badge">' + esc(s) + '</span>';
  }
  function runStatusBadge(s) {
    if (!s) return '<span class="entra-badge">Unknown</span>';
    var sl = s.toLowerCase();
    if (sl === 'succeeded') return '<span class="entra-badge entra-badge-ok">Succeeded</span>';
    if (sl === 'failed')    return '<span class="entra-badge entra-badge-danger">Failed</span>';
    if (sl === 'running')   return '<span class="entra-badge entra-badge-accent">Running</span>';
    if (sl === 'waiting')   return '<span class="entra-badge entra-badge-warn">Waiting</span>';
    if (sl === 'cancelled' || sl === 'canceled') return '<span class="entra-badge">Cancelled</span>';
    return '<span class="entra-badge">' + esc(s) + '</span>';
  }

  function findingsCountByCategory(actions) {
    var byCat = {};
    (actions || []).forEach(function(a) {
      (a.sensitiveFindings || []).forEach(function(f) {
        byCat[f.type] = (byCat[f.type] || 0) + 1;
      });
    });
    return byCat;
  }
  function totalFindings(actions) {
    var n = 0;
    (actions || []).forEach(function(a) { n += (a.sensitiveFindings || []).length; });
    return n;
  }

  function cssEscape(s) {
    if (window.CSS && typeof CSS.escape === 'function') return CSS.escape(s);
    return String(s).replace(/[^a-zA-Z0-9_\-]/g, function(c) { return '\\' + c; });
  }

  function riskBadgeHTML(la) {
    var sev = logicAppSev(la);
    var titleByCls = {
      'entra-badge-danger': 'Recent run contained a sensitive value',
      'entra-badge-warn':   'Managed identity attached — privesc surface',
      'entra-badge-accent': 'Public trigger (HTTP / webhook) or workflow disabled',
    };
    if (!sev || sev === 'none') return '<span class="dim small">-</span>';
    // sevBadgeUniform already returns the right colored bubble. Wrap with
    // the title that gives the operator the why behind the severity.
    var html = sevBadgeUniform(sev);
    var cls = sev === 'critical' ? 'entra-badge-danger'
            : sev === 'high'     ? 'entra-badge-warn'
            : 'entra-badge-accent';
    return html.replace(/(class="[^"]*")/, '$1 title="' + titleByCls[cls] + '"');
  }

  function refreshRiskCell(la) {
    var tr = document.querySelector('#sec-logicapps tr[data-row-id="' + cssEscape(la.id) + '"]');
    if (!tr) return;
    var keepSelected = tr.classList.contains('entra-row-selected');
    tr.className = (entraRowCls(logicAppSev(la)) + (keepSelected ? ' entra-row-selected' : '')).trim();
    var riskCell = tr.querySelector('.la-risk-cell');
    if (riskCell) riskCell.innerHTML = riskBadgeHTML(la);
  }

  function renderLogicAppsTable(rows) {
    gLogicAppsData = rows || [];
    clearFindings('Logic Apps');
    var sorted = sortBySeverity(gLogicAppsData, logicAppSev, 'name');
    var html = '';
    sorted.forEach(function(la) {
      var sev    = logicAppSev(la);
      var rowCls = entraRowCls(sev);
      var enabled = (la.state || '').toLowerCase() === 'enabled';
      if (enabled && la.managedIdentityType) {
        pushFinding('Logic Apps', 'high', la.name,
          'Managed identity attached (' + la.managedIdentityType + ') - workflow can mint tokens for the assigned identity',
          { resourceId: la.id, designerUrl: la.designerUrl, runsUrl: la.runsUrl });
      } else if (enabled && la.hasPublicTrigger) {
        pushFinding('Logic Apps', 'medium', la.name,
          'Public trigger (' + (la.triggerTypes || []).join(', ') + ') - accepts external input',
          { resourceId: la.id, designerUrl: la.designerUrl, runsUrl: la.runsUrl });
      }
      var triggerHTML = (la.triggerTypes && la.triggerTypes.length)
        ? la.triggerTypes.map(function(t) {
            var dangerous = (t === 'Request' || t === 'HttpWebhook' || t === 'ApiConnectionWebhook' || t === 'Http');
            return '<span class="entra-badge ' + (dangerous ? 'entra-badge-warn' : '') + '">' + esc(t) + '</span>';
          }).join(' ')
        : '<span class="dim small">-</span>';
      var identityHTML = la.managedIdentityType
        ? '<span class="entra-badge entra-badge-danger" title="Privesc surface - workflow can mint tokens for this identity">' + esc(la.managedIdentityType) + '</span>'
        : '<span class="dim small">none</span>';
      html += '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') +
        ' data-row-id="' + esc(la.id || '') + '" data-cat="logicapps">' +
        '<td><b>' + esc(la.name) + '</b></td>' +
        '<td>' + stateBadge(la.state) + '</td>' +
        '<td class="dim">' + esc(la.location || '-') + '</td>' +
        '<td>' + triggerHTML + '</td>' +
        '<td>' + identityHTML + '</td>' +
        '<td class="la-risk-cell">' + riskBadgeHTML(la) + '</td>' +
        '<td class="dim">' + esc(fmtDate(la.changedTime || la.createdTime)) + '</td>' +
        '</tr>';
    });
    if (html === '') {
      tbody.innerHTML = '<tr class="empty-row"><td colspan="7" class="dim" style="text-align:center;padding:20px;font-style:italic">No Logic Apps found.</td></tr>';
    } else {
      tbody.innerHTML = html;
    }
    countBadge.textContent = String(gLogicAppsData.length);
    if (typeof renderInteresting === 'function') renderInteresting();
  }

  async function laFetchRunsForHost(host, la) {
    var appId = la.id;
    if (runsCacheByApp[appId]) {
      host.innerHTML = renderRunsTableHTML(runsCacheByApp[appId]);
      return;
    }
    var tokenId = window.azpToken && window.azpToken.getActiveId && window.azpToken.getActiveId();
    if (!tokenId) {
      host.innerHTML = '<div class="dim small" style="padding:8px 0">No active token - set one on the Tokens page.</div>';
      return;
    }
    try {
      var r = await fetch('/api/logicapps/runs', {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({ tokenId: tokenId, resourceId: appId }),
      });
      if (!r.ok) {
        var msg = await r.text();
        try { msg = JSON.parse(msg).error || msg; } catch(_) {}
        throw new Error(msg);
      }
      var runs = (await r.json()) || [];
      runs = runs.slice(0, 10);
      runsCacheByApp[appId] = runs;
      host.innerHTML = renderRunsTableHTML(runs);
    } catch (e) {
      host.innerHTML = '<div class="entra-badge entra-badge-danger" style="margin:6px 0">' + esc(e.message) + '</div>';
    }
  }

  function renderRunsTableHTML(runs) {
    if (!runs || runs.length === 0) {
      return '<div class="dim small" style="padding:8px 0">No runs recorded for this Logic App.</div>';
    }
    var rows = '';
    runs.forEach(function(run) {
      var nm = run.name || '';
      var shortName = nm.length > 24 ? (nm.slice(0, 24) + '…') : (nm || '-');
      rows += '<tr data-run-id="' + esc(run.id || '') + '" data-cat="logicappsrun">' +
        '<td class="mono"><b>' + esc(shortName) + '</b></td>' +
        '<td>' + runStatusBadge(run.status) + '</td>' +
        '<td class="dim">' + esc(run.trigger || '-') + '</td>' +
        '<td class="dim">' + esc(fmtDate(run.startTime)) + '</td>' +
        '<td class="dim">' + esc(fmtDate(run.endTime)) + '</td>' +
        '<td class="la-run-findings dim small">click to scan</td>' +
        '</tr>';
    });
    return '<div class="tbl-wrap la-runs-tablewrap"><table class="la-runs-table">' +
      '<thead><tr>' +
        '<th>Run</th><th style="width:100px">Status</th><th>Trigger</th>' +
        '<th style="width:130px">Start</th><th style="width:130px">End</th>' +
        '<th>Findings</th>' +
      '</tr></thead>' +
      '<tbody>' + rows + '</tbody>' +
    '</table></div>';
  }

  async function laFetchActionsForRun(runRowTr, la, run) {
    var runId = run.id;
    var host = runRowTr.querySelector('.la-run-findings');
    if (actionsCacheByRun[runId]) {
      return toggleActionsDetail(runRowTr, la, run, actionsCacheByRun[runId]);
    }
    if (host) host.innerHTML = '<span class="spinner" style="display:inline-block;vertical-align:middle;margin-right:6px"></span>scanning…';
    var tokenId = window.azpToken && window.azpToken.getActiveId && window.azpToken.getActiveId();
    if (!tokenId) {
      if (host) host.innerHTML = '<span class="entra-badge entra-badge-warn">no token</span>';
      return;
    }
    try {
      var r = await fetch('/api/logicapps/actions', {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({ tokenId: tokenId, runResourceId: runId }),
      });
      if (!r.ok) {
        var msg = await r.text();
        try { msg = JSON.parse(msg).error || msg; } catch(_) {}
        throw new Error(msg);
      }
      var actions = (await r.json()) || [];
      actionsCacheByRun[runId] = actions;
      var n = totalFindings(actions);
      if (host) {
        host.innerHTML = n > 0
          ? '<span class="entra-badge entra-badge-danger">' + n + ' sensitive</span>'
          : '<span class="dim small">none</span>';
      }
      if (n > 0) {
        var bumped = false;
        actions.forEach(function(a) {
          (a.sensitiveFindings || []).forEach(function(f) {
            if (LA_HIGH_SIGNAL_FINDINGS[f.type]) bumped = true;
          });
        });
        if (bumped) {
          la._hasFindings = true;
          var cats = Object.keys(findingsCountByCategory(actions)).join(', ');
          pushFinding('Logic Apps', 'critical', la.name,
            'Recent run "' + (run.name || run.id) + '" contained sensitive values (' + cats + ')',
            { resourceId: la.id, designerUrl: la.designerUrl, runsUrl: la.runsUrl, runId: run.id });
          refreshRiskCell(la);
          if (typeof renderInteresting === 'function') renderInteresting();
        }
      }
      toggleActionsDetail(runRowTr, la, run, actions);
    } catch (e) {
      if (host) host.innerHTML = '<span class="entra-badge entra-badge-danger" title="' + esc(e.message) + '">error</span>';
    }
  }

  function toggleActionsDetail(runRowTr, la, run, actions) {
    var nestedTbody = runRowTr.parentElement;
    var existing = nestedTbody.querySelector('tr.la-actions-detail-row[data-run-id="' + cssEscape(run.id) + '"]');
    if (existing) {
      existing.remove();
      runRowTr.classList.remove('la-run-selected');
      return;
    }
    nestedTbody.querySelectorAll('tr.la-actions-detail-row').forEach(function(n) { n.remove(); });
    nestedTbody.querySelectorAll('tr.la-run-selected').forEach(function(n) { n.classList.remove('la-run-selected'); });
    runRowTr.classList.add('la-run-selected');
    var detailTr = document.createElement('tr');
    detailTr.className = 'la-actions-detail-row';
    detailTr.setAttribute('data-run-id', run.id);
    var td = document.createElement('td');
    td.colSpan = runRowTr.children.length;
    td.innerHTML = renderActionsDetailHTML(la, run, actions);
    detailTr.appendChild(td);
    runRowTr.after(detailTr);
  }

  function renderActionsDetailHTML(la, run, actions) {
    var n = totalFindings(actions);
    var nm = run.name || '';
    var html = '<div class="la-actions-detail">';
    html += '<div class="la-subhead">Sensitive-data findings <span class="dim small">(run ' + esc(nm.slice(0, 16)) + '…)</span></div>';
    if (n === 0) {
      html += '<div class="dim small" style="padding:6px 0">No sensitive values detected in this run\'s action inputs / outputs.</div>';
      html += '</div>';
      return html;
    }
    var byCat = findingsCountByCategory(actions);
    html += '<div class="entra-detail-meta" style="margin:6px 0 12px">';
    Object.keys(byCat).forEach(function(cat) {
      var hi = LA_HIGH_SIGNAL_FINDINGS[cat];
      html += '<span class="entra-badge ' + (hi ? 'entra-badge-danger' : 'entra-badge-warn') + '">' + esc(cat) + ': ' + byCat[cat] + '</span>';
    });
    html += '</div>';
    (actions || []).forEach(function(a) {
      var findings = a.sensitiveFindings || [];
      if (!findings.length) return;
      html += '<div class="la-action-block">';
      html += '<div class="la-action-block-header"><b>' + esc(a.name) + '</b>' +
        ' <span class="dim small">' + esc(a.status || '') + ' · ' + esc(fmtDate(a.startTime)) + '</span></div>';
      html += '<div class="entra-detail-meta">';
      findings.forEach(function(f) {
        var hi = LA_HIGH_SIGNAL_FINDINGS[f.type];
        var val = (f.value || '');
        var shown = val.length > 60 ? (val.slice(0, 60) + '…') : val;
        html += '<span class="entra-badge ' + (hi ? 'entra-badge-danger' : 'entra-badge-warn') +
          '" title="' + esc(f.context || '') + '">' +
            esc(f.type) + ': <code>' + esc(f.key) + '=' + esc(shown) + '</code>' +
          '</span>';
      });
      html += '</div>';
      html += '</div>';
    });
    html += '</div>';
    return html;
  }

  /* ── Wire-up ─────────────────────────────────────────────────────────── */

  btn.addEventListener('click', async function() {
    var tokenId = window.azpToken && window.azpToken.getActiveId && window.azpToken.getActiveId();
    if (!tokenId) { toast('No active token - set one on the Tokens page.', 'warn'); return; }
    btn.disabled = true;
    showStatus('logicapps', 'running', 'Enumerating Logic Apps via ARM…');
    runsCacheByApp = {};
    actionsCacheByRun = {};
    try {
      var r = await fetch('/api/logicapps/list', {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({ tokenId: tokenId }),
      });
      if (!r.ok) {
        var msg = await r.text();
        try { msg = JSON.parse(msg).error || msg; } catch(_) {}
        throw new Error(msg);
      }
      var apps = (await r.json()) || [];
      renderLogicAppsTable(apps);
      var enabledN = apps.filter(function(a) { return (a.state || '').toLowerCase() === 'enabled'; }).length;
      var miN      = apps.filter(function(a) { return !!a.managedIdentityType; }).length;
      var pubN     = apps.filter(function(a) { return a.hasPublicTrigger; }).length;
      var parts = ['✓ Enumerated ' + apps.length + ' app' + (apps.length !== 1 ? 's' : '')];
      if (enabledN < apps.length) parts.push((apps.length - enabledN) + ' disabled');
      if (miN > 0)  parts.push(miN + ' with managed identity');
      if (pubN > 0) parts.push(pubN + ' with public trigger');
      showStatus('logicapps', 'done', parts.join(' · '));
      // Persist successful Logic Apps enum.
      try { window.SECTION_CACHES && window.SECTION_CACHES.logicapps.persist(); } catch (_) {}
    } catch (e) {
      showStatus('logicapps', 'error', '✗ ' + e.message);
    }
    btn.disabled = false;
  });

  /* The global click handler in app.js dispatches Logic App rows to
     entraDetailFor('logicapps', rowId), which calls logicAppsDetailHTML().
     That returns the shell with a .la-runs-wrap placeholder; this observer
     watches for the inject and kicks off the lazy run fetch. */
  var laObserveTarget = document.getElementById('sec-logicapps');
  if (laObserveTarget) {
    var mo = new MutationObserver(function(records) {
      records.forEach(function(rec) {
        rec.addedNodes && rec.addedNodes.forEach(function(node) {
          if (!(node instanceof HTMLElement)) return;
          var hosts = node.matches && node.matches('.la-runs-wrap')
            ? [node]
            : (node.querySelectorAll ? Array.from(node.querySelectorAll('.la-runs-wrap')) : []);
          hosts.forEach(function(wrap) {
            var appId = wrap.dataset.laId;
            var la    = (gLogicAppsData || []).find(function(x) { return x.id === appId; });
            var host  = wrap.querySelector('.la-runs-host');
            if (la && host) laFetchRunsForHost(host, la);
          });
        });
      });
    });
    mo.observe(laObserveTarget, { childList: true, subtree: true });
  }

  /* Nested run-row click handler - distinct from the global entra handler
     because nested rows have different semantics (fetch actions, third-
     level detail). Bubbling is stopped so the outer logic-app row doesn't
     collapse. */
  document.addEventListener('click', function(e) {
    var tr = e.target.closest('#sec-logicapps tr[data-run-id][data-cat="logicappsrun"]');
    if (!tr) return;
    if (e.target.closest('button, a, [onclick]')) return;
    e.stopPropagation();
    var runId = tr.dataset.runId;
    var outer = tr.closest('tr.entra-detail-row');
    if (!outer) return;
    var laRow = outer.previousElementSibling;
    if (!laRow) return;
    var appId = laRow.dataset.rowId;
    var la    = (gLogicAppsData || []).find(function(x) { return x.id === appId; });
    if (!la) return;
    var runs  = runsCacheByApp[appId] || [];
    var run   = runs.find(function(r) { return r.id === runId; });
    if (!run) return;
    laFetchActionsForRun(tr, la, run);
  });
})();

/* Module-level Logic Apps detail renderer - called by entraDetailFor when
   the operator clicks a logicapps row. Returns the shell HTML; the
   MutationObserver inside the IIFE picks up the .la-runs-wrap injection
   and fires the lazy run fetch. */
function logicAppsDetailHTML(la) {
  var designerUrl = la.designerUrl || '';
  var runsUrl     = la.runsUrl     || '';
  var trigger     = (la.triggerTypes || []).join(', ') || '-';
  var miType      = la.managedIdentityType || 'None';
  var html = '<div class="entra-detail-content la-detail">';
  html += '<h4>' + esc(la.name) + '</h4>';
  html += '<dl class="entra-detail-kv">';
  html += '<dt>resource id</dt><dd><code>' + esc(la.id) + '</code></dd>';
  html += '<dt>location</dt><dd>' + esc(la.location || '-') + '</dd>';
  html += '<dt>state</dt><dd>' + esc(la.state || '-') + '</dd>';
  html += '<dt>trigger types</dt><dd>' + esc(trigger) + '</dd>';
  html += '<dt>managed identity</dt><dd>' + esc(miType) + '</dd>';
  html += '<dt>created</dt><dd>' + esc(fmtDate(la.createdTime)) + '</dd>';
  html += '<dt>last change</dt><dd>' + esc(fmtDate(la.changedTime)) + '</dd>';
  html += '</dl>';
  html += '<div class="entra-detail-meta la-chips">';
  if (designerUrl) {
    html += '<a class="entra-badge entra-badge-accent la-chip-link" target="_blank" rel="noopener noreferrer" href="' + esc(designerUrl) + '" title="Open in Azure Portal Designer">Designer</a>';
  }
  if (runsUrl) {
    html += '<a class="entra-badge entra-badge-accent la-chip-link" target="_blank" rel="noopener noreferrer" href="' + esc(runsUrl) + '" title="Open Run History in Azure Portal">Run History</a>';
  }
  if (la.hasPublicTrigger) {
    html += '<span class="entra-badge entra-badge-warn" title="Trigger accepts external input">Public trigger</span>';
  }
  if (la.managedIdentityType) {
    html += '<span class="entra-badge entra-badge-danger" title="Workflow can mint tokens for the assigned identity">Managed identity</span>';
  }
  html += '</div>';
  html += '<div class="la-runs-wrap" data-la-id="' + esc(la.id) + '">';
  html += '<div class="la-subhead">Recent runs <span class="dim small">(top 10)</span></div>';
  html += '<div class="la-runs-host"><div class="dim small" style="padding:8px 0">' +
    '<span class="spinner" style="display:inline-block;vertical-align:middle;margin-right:8px"></span>Loading runs…</div></div>';
  html += '</div>';
  html += '</div>';
  return html;
}


/* ════════════════════════════════════════════════════════════════════
   STORAGE EXPLORER (Entra-style density + sensitive-data markers)
   ──────────────────────────────────────────────────────────────────
   Three-level navigation (accounts → containers → blobs) preserved,
   but rendered through the Entra contract:
     - bold first cell, dim other cells, mono dim for IDs
     - sortBySeverity + entraRowCls + click-to-detail on accounts
     - severity badges on accounts, containers, scanned blobs
     - JSON/CSV export via ENTRA_DATA_ACCESSORS['storageexplorer']
     - action-narrative status via showStatus('blob', ...)

   Sensitive-data scan: each blob's content is scanned client-side
   on view using regex patterns ported from internal/logicapps/
   ScanForSensitiveData. Findings are cached by account|container|blob
   so a return visit re-paints the red 'findings' badge without
   re-downloading.
   ════════════════════════════════════════════════════════════════════ */

// Global accessor target for downloadEntra + detail handler.
var gStorageExplorerData = { accounts: [], currentContainers: [], currentBlobs: [] };

// Map<account|container|blob, Array<{type,key,value,context}>>. Populated
// whenever the operator views a blob.
var gBlobFindings = {};
function blobFindingKey(account, container, blobName) {
  return account + '|' + container + '|' + blobName;
}

// Ported from internal/logicapps/logicapps.go ScanForSensitiveData. Same
// patterns, same group indices, dedupe by type:value just like the Go
// implementation. Used both in the blob viewer and to mark the row.
var STORAGE_SENSITIVE_PATTERNS = [
  { type: 'API Key',
    re: /(api[_\-]?key|apikey|x-api-key|ocp-apim-subscription-key|subscription[_\-]?key)\s*[":=]+\s*"?([^\s"',}{)\]]{8,})/gi },
  { type: 'Password / Secret',
    re: /(password|passwd|pwd|secret|client[_\-]?secret|shared[_\-]?key|access[_\-]?key|account[_\-]?key)\s*[":=]+\s*"?([^\s"',}{)\]]{4,})/gi },
  { type: 'Tenant ID',
    re: /(tenant[_\-]?id|tenantId)\s*[":=]+\s*"?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/gi },
  { type: 'App / Client ID',
    re: /(app[_\-]?id|client[_\-]?id|application[_\-]?id|appId|clientId)\s*[":=]+\s*"?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/gi },
  { type: 'Username / Email',
    re: /(username|user[_\-]?name|email|mail|upn|userPrincipalName|login)\s*[":=]+\s*"?([^\s"',}{)\]]+@[^\s"',}{)\]]+)/gi },
  { type: 'Bearer Token',
    re: /(bearer)\s+([A-Za-z0-9\-._~+/]{20,}=*)/gi },
  { type: 'Connection String',
    re: /(Server|Data Source|AccountKey|SharedAccessKey|AccountName)\s*=\s*([^;"'\s]{6,})/gi },
];

function scanForSensitiveData(content) {
  if (!content) return [];
  var findings = [];
  var seen = {};
  STORAGE_SENSITIVE_PATTERNS.forEach(function(sp) {
    sp.re.lastIndex = 0; // reset stateful global regex
    var m;
    while ((m = sp.re.exec(content)) !== null) {
      if (m.length < 3) continue;
      var key = m[1], val = m[2];
      var dedupKey = sp.type + ':' + val;
      if (seen[dedupKey]) continue;
      seen[dedupKey] = true;
      var idx = m.index;
      var ctxStart = Math.max(0, idx - 30);
      var ctxEnd = Math.min(content.length, idx + m[0].length + 30);
      findings.push({
        type: sp.type,
        key: key,
        value: val,
        context: content.substring(ctxStart, ctxEnd),
      });
    }
  });
  return findings;
}

// ── Severity helpers ─────────────────────────────────────────
// account.containerSummary.hasPublic gets populated *after* containers
// load — the row tint updates on next render.
function storageAccountSev(a) {
  var props = a.properties || {};
  var pubAtAccount = !!props.allowBlobPublicAccess;
  var hasPubContainer = !!(a.containerSummary && a.containerSummary.hasPublic);
  var failed = !!(a.containerSummary && a.containerSummary.failed);
  var enc = props.encryption || {};
  var keySource = (enc.keySource || '').toLowerCase();
  // keySource 'Microsoft.Storage' = platform-managed; 'Microsoft.Keyvault' =
  // customer-managed. Configured-but-not-CMK fits the medium bucket.
  var noCMK = keySource === 'microsoft.storage';
  if (pubAtAccount && hasPubContainer) return 'critical';
  if (pubAtAccount)                    return 'high';
  if (noCMK)                           return 'medium';
  if (failed)                          return 'low';
  return 'none';
}

function storageContainerSev(c) {
  var pa = ((c.properties && c.properties.publicAccess) || 'None');
  if (pa === 'Container') return 'critical';
  if (pa === 'Blob')      return 'high';
  return 'none';
}

function storageBlobSev(b) {
  var n = (b.findings || []).length;
  if (n >= 3) return 'critical';
  if (n >= 1) return 'high';
  return 'none';
}

// ── ENTRA_DATA_ACCESSORS wire-up ─────────────────────────────
// Has to land after ENTRA_DATA_ACCESSORS is declared; runs immediately
// since this IIFE evaluates after the entra block above.
ENTRA_DATA_ACCESSORS['storageexplorer'] = function() {
  return (gStorageExplorerData && gStorageExplorerData.accounts) || [];
};

// Per-view exporter for the deeper-level tables (containers + blobs).
// downloadEntra('storageexplorer', ...) handles accounts; this covers
// the drilled-in views without inventing a new ENTRA_DATA_ACCESSORS
// entry for each drill level.
window.downloadStorageExplorerView = function(view, format) {
  var rows;
  if (view === 'containers') rows = gStorageExplorerData.currentContainers || [];
  else if (view === 'blobs') rows = gStorageExplorerData.currentBlobs || [];
  else return;
  if (!rows.length) { toast('Nothing to export', 'warn'); return; }
  var blob, name;
  if (format === 'csv') {
    blob = new Blob([toCSV(rows)], { type: 'text/csv' });
    name = 'azprowl-storageexplorer-' + view + '.csv';
  } else {
    blob = new Blob([JSON.stringify(rows, null, 2)], { type: 'application/json' });
    name = 'azprowl-storageexplorer-' + view + '.json';
  }
  var url = URL.createObjectURL(blob);
  var a = document.createElement('a');
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(function() { URL.revokeObjectURL(url); }, 250);
};

(function initBlobBrowser() {
  var currentAccount = null;   // {name, resourceGroup, subscriptionId}
  var currentContainer = null; // string
  var currentPrefix = '';      // virtual folder path
  var cachedPrefixes = [];

  var accountsCard   = document.getElementById('blobAccountsCard');
  var containersCard = document.getElementById('blobContainersCard');
  var listCard       = document.getElementById('blobListCard');
  var viewCard       = document.getElementById('blobViewCard');
  var breadcrumb     = document.getElementById('blobBreadcrumb');

  function tokenId() { return window.azpToken.getActiveId(); }

  function formatBytes(bytes) {
    if (bytes == null) return '<span class="dim">—</span>';
    if (bytes === 0) return '0 B';
    var units = ['B', 'KB', 'MB', 'GB', 'TB'];
    var i = Math.floor(Math.log(bytes) / Math.log(1024));
    return (bytes / Math.pow(1024, i)).toFixed(i > 0 ? 1 : 0) + ' ' + units[i];
  }

  function shortName(fullName, prefix) {
    if (prefix && fullName.startsWith(prefix)) return fullName.substring(prefix.length);
    return fullName;
  }

  function sevBadge(sev) { return sevBadgeUniform(sev); }

  // ── Breadcrumb ──────────────────────────────────────────────
  function updateBreadcrumb() {
    var parts = ['<a href="#" onclick="blobNavAccounts();return false">Storage Accounts</a>'];
    if (currentAccount) {
      parts.push(' <span class="dim">›</span> <a href="#" onclick="blobNavContainers();return false">' + esc(currentAccount.name) + '</a>');
    }
    if (currentContainer) {
      if (currentPrefix) {
        parts.push(' <span class="dim">›</span> <a href="#" onclick="blobNavBlobs(\'\');return false">' + esc(currentContainer) + '</a>');
        var segments = currentPrefix.replace(/\/$/, '').split('/');
        for (var i = 0; i < segments.length; i++) {
          var partial = segments.slice(0, i + 1).join('/') + '/';
          if (i < segments.length - 1) {
            parts.push(' <span class="dim">›</span> <a href="#" onclick="blobNavBlobs(\'' + esc(partial) + '\');return false">' + esc(segments[i]) + '</a>');
          } else {
            parts.push(' <span class="dim">›</span> <strong>' + esc(segments[i]) + '</strong>');
          }
        }
      } else {
        parts.push(' <span class="dim">›</span> <strong>' + esc(currentContainer) + '</strong>');
      }
    }
    breadcrumb.innerHTML = parts.join('');
    breadcrumb.style.display = currentAccount ? 'block' : 'none';
  }

  // ── Navigation helpers (exposed globally) ───────────────────
  window.blobNavAccounts = function() {
    currentAccount = null; currentContainer = null; currentPrefix = '';
    containersCard.style.display = 'none';
    listCard.style.display = 'none';
    viewCard.style.display = 'none';
    accountsCard.style.display = '';
    updateBreadcrumb();
  };

  window.blobNavContainers = async function() {
    currentContainer = null; currentPrefix = '';
    listCard.style.display = 'none';
    viewCard.style.display = 'none';
    await loadContainers();
    updateBreadcrumb();
  };

  window.blobNavBlobs = async function(prefix) {
    currentPrefix = prefix || '';
    viewCard.style.display = 'none';
    await loadBlobs();
    updateBreadcrumb();
  };

  // ── Render storage accounts table (with severity + click-to-detail) ─
  function renderAccountsTable() {
    var rows = sortBySeverity(gStorageExplorerData.accounts.slice(), storageAccountSev, 'name');
    var tbody = document.getElementById('blobAccountsTbody');
    if (!rows.length) {
      tbody.innerHTML = emptyRow(6, 'No storage accounts found.');
      document.getElementById('blobAccountsCount').textContent = '0';
      return;
    }
    var html = '';
    rows.forEach(function(a) {
      var props = a.properties || {};
      var pub = !!props.allowBlobPublicAccess;
      var pubBadge = pub
        ? '<span class="entra-badge entra-badge-danger">PUBLIC</span>'
        : '<span class="dim small">—</span>';
      var sev = storageAccountSev(a);
      var rowCls = entraRowCls(sev);
      // ID anchor — use account name (unique within the subscription) since
      // ARM resource IDs are long and the table key only needs to round-trip
      // to gStorageExplorerData.accounts in entraDetailFor.
      var rowId = a.name;
      html += '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') +
        ' data-row-id="' + esc(rowId) + '" data-cat="storageexplorer">' +
        '<td><b>' + esc(a.name) + '</b></td>' +
        '<td class="dim">' + esc(a.location || '') + '</td>' +
        '<td class="dim">' + esc(a.kind || '') + '</td>' +
        '<td>' + pubBadge + '</td>' +
        '<td>' + sevBadge(sev) + '</td>' +
        '<td><button class="btn-ghost btn-sm" onclick="blobBrowseAccount(\'' + esc(a.name) + '\')">Browse</button></td>' +
      '</tr>';
    });
    tbody.innerHTML = html;
    document.getElementById('blobAccountsCount').textContent = rows.length;
  }

  // ── Enumerate storage accounts ──────────────────────────────
  document.getElementById('blobEnumBtn').addEventListener('click', async function() {
    if (!tokenId()) { toast('Select a token first', 'error'); return; }
    var btn = document.getElementById('blobEnumBtn');
    btn.disabled = true;
    showStatus('blob', 'running', 'Enumerating storage accounts via ARM…');
    containersCard.style.display = 'none';
    listCard.style.display = 'none';
    viewCard.style.display = 'none';
    currentAccount = null; currentContainer = null; currentPrefix = '';
    try {
      var resp = await fetch('/api/blob/accounts', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tokenId: tokenId() })
      });
      if (!resp.ok) throw new Error('HTTP ' + resp.status + ' — ' + (await resp.text() || 'no body'));
      var data = await resp.json();
      if (data && data.error) throw new Error(data.error);
      if (data == null) data = {};
      gStorageExplorerData.accounts = data || [];
      // Reset any per-account container-summary enrichment from a prior run.
      gStorageExplorerData.accounts.forEach(function(a) { a.containerSummary = null; });
      renderAccountsTable();
      var n = gStorageExplorerData.accounts.length;
      var pubCount = gStorageExplorerData.accounts.filter(function(a) {
        return a.properties && a.properties.allowBlobPublicAccess;
      }).length;
      var summary = '✓ Enumerated ' + n + ' account' + (n === 1 ? '' : 's');
      if (pubCount > 0) summary += ' (' + pubCount + ' with anonymous blob access)';
      showStatus('blob', 'done', summary);
      accountsCard.style.display = '';
      updateBreadcrumb();
    } catch(e) {
      showStatus('blob', 'error', '✗ ' + e.message);
      toast('Error: ' + e.message, 'error');
    }
    btn.disabled = false;
  });

  // ── Browse a storage account → load containers ──────────────
  // Keep the accounts table visible underneath so the operator can pivot
  // to a different account in a single click. The blob list + viewer
  // still get hidden — they belong to a deeper drill that doesn't
  // apply to the newly selected account.
  window.blobBrowseAccount = async function(accountName) {
    var a = gStorageExplorerData.accounts.find(function(x) { return x.name === accountName; });
    if (!a) return;
    currentAccount = { name: a.name, resourceGroup: a.resourceGroup, subscriptionId: a.subscriptionId };
    currentContainer = null; currentPrefix = '';
    listCard.style.display = 'none';
    viewCard.style.display = 'none';
    await loadContainers();
    updateBreadcrumb();
  };

  async function loadContainers() {
    document.getElementById('blobContainersTitle').textContent = 'Containers — ' + currentAccount.name;
    document.getElementById('blobContainersLoading').style.display = '';
    containersCard.style.display = '';
    document.getElementById('blobContainersTbody').innerHTML = '';
    showStatus('blob', 'running', 'Listing containers in ' + currentAccount.name + '…');
    try {
      var resp = await fetch('/api/blob/containers', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tokenId: tokenId(),
          accountName: currentAccount.name,
          resourceGroup: currentAccount.resourceGroup,
          subscriptionId: currentAccount.subscriptionId
        })
      });
      if (!resp.ok) throw new Error('HTTP ' + resp.status + ' — ' + (await resp.text() || 'no body'));
      var data = await resp.json();
      if (data && data.error) throw new Error(data.error);
      if (data == null) data = {};
      var containers = data || [];
      gStorageExplorerData.currentContainers = containers;
      // Update account-level enrichment so the parent row's severity
      // upgrades from "high" to "critical" once a public container is
      // confirmed. Tracked back into the cached account so the row
      // re-tints next time the accounts table renders.
      var hasPublic = containers.some(function(c) {
        var pa = (c.properties && c.properties.publicAccess) || 'None';
        return pa === 'Container' || pa === 'Blob';
      });
      var acct = gStorageExplorerData.accounts.find(function(x) { return x.name === currentAccount.name; });
      if (acct) acct.containerSummary = { hasPublic: hasPublic, count: containers.length, failed: false };

      var sorted = sortBySeverity(containers.slice(), storageContainerSev, 'name');
      document.getElementById('blobContainersCount').textContent = containers.length;
      var tbody = document.getElementById('blobContainersTbody');
      if (containers.length === 0) {
        tbody.innerHTML = emptyRow(5, 'No containers in ' + esc(currentAccount.name) + '. Click Browse on another account to switch.');
      } else {
        tbody.innerHTML = sorted.map(function(c) {
          var pa = (c.properties && c.properties.publicAccess) || 'None';
          var mod = (c.properties && c.properties.lastModifiedTime) || '';
          var sev = storageContainerSev(c);
          var rowCls = entraRowCls(sev);
          var paBadge = pa === 'None'
            ? '<span class="dim small">—</span>'
            : (pa === 'Container'
                ? '<span class="entra-badge entra-badge-danger">' + esc(pa) + '</span>'
                : '<span class="entra-badge entra-badge-warn">' + esc(pa) + '</span>');
          return '<tr' + (rowCls ? ' class="' + rowCls + '"' : '') + '>' +
            '<td><b>' + esc(c.name) + '</b></td>' +
            '<td>' + paBadge + '</td>' +
            '<td class="dim">' + (mod ? fmtDate(mod) : '<span class="dim">—</span>') + '</td>' +
            '<td>' + sevBadge(sev) + '</td>' +
            '<td><button class="btn-ghost btn-sm" onclick="blobBrowseContainer(\'' + esc(c.name) + '\')">Browse</button></td>' +
          '</tr>';
        }).join('');
      }
      var pubN = containers.filter(function(c) {
        var pa = (c.properties && c.properties.publicAccess) || 'None';
        return pa === 'Container' || pa === 'Blob';
      }).length;
      showStatus('blob', 'done', '✓ ' + containers.length + ' container' + (containers.length === 1 ? '' : 's') +
        (pubN > 0 ? ' (' + pubN + ' with public access)' : ''));
    } catch(e) {
      // Mark the account row as low-severity (enumeration failed at
      // container layer) so the operator sees it on a retry.
      var acct = gStorageExplorerData.accounts.find(function(x) { return x.name === currentAccount.name; });
      if (acct) acct.containerSummary = { hasPublic: false, count: 0, failed: true };
      document.getElementById('blobContainersTbody').innerHTML =
        '<tr class="empty-row"><td colspan="5" style="color:var(--color-danger);">Error: ' + esc(e.message) + '</td></tr>';
      showStatus('blob', 'error', '✗ ' + e.message);
    }
    document.getElementById('blobContainersLoading').style.display = 'none';
    // Don't scrollIntoView — the accounts table stays visible above
    // (since the prior fix removed the accountsCard hide) and yanking
    // the scroll to the containers card pushes accounts out of the
    // viewport, which the operator perceives as the parent collapsing
    // and Browse disappearing — especially noticeable when containers
    // is empty and the card is short.
  }

  // ── Browse a container → load blobs ─────────────────────────
  // Same idea as blobBrowseAccount: keep the containers table visible so
  // the operator can hop between containers without round-tripping
  // through the breadcrumb. Only the blob viewer hides — it's bound to
  // a specific blob that no longer applies once the container changes.
  window.blobBrowseContainer = async function(name) {
    currentContainer = name;
    currentPrefix = '';
    viewCard.style.display = 'none';
    await loadBlobs();
    updateBreadcrumb();
  };

  async function loadBlobs() {
    var title = currentContainer;
    if (currentPrefix) title += ' / ' + currentPrefix;
    document.getElementById('blobListTitle').textContent = title;
    document.getElementById('blobListLoading').style.display = '';
    listCard.style.display = '';
    document.getElementById('blobListTbody').innerHTML = '';
    document.getElementById('blobSearch').value = '';
    showStatus('blob', 'running', 'Listing blobs in ' + currentContainer + (currentPrefix ? '/' + currentPrefix : '') + '…');
    try {
      var resp = await fetch('/api/blob/list', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tokenId: tokenId(),
          accountName: currentAccount.name,
          containerName: currentContainer,
          prefix: currentPrefix
        })
      });
      if (!resp.ok) throw new Error('HTTP ' + resp.status + ' — ' + (await resp.text() || 'no body'));
      var data = await resp.json();
      if (data && data.error) throw new Error(data.error);
      if (data == null) data = {};
      var blobs = data.blobs || [];
      // Attach any previously-scanned findings so the marker survives
      // re-navigation without forcing the operator to re-view the blob.
      blobs.forEach(function(b) {
        var k = blobFindingKey(currentAccount.name, currentContainer, b.Name);
        b.findings = gBlobFindings[k] || null;
      });
      gStorageExplorerData.currentBlobs = blobs;
      cachedPrefixes = data.prefixes || [];
      renderBlobTable();
      showStatus('blob', 'done', '✓ ' + blobs.length + ' blob' + (blobs.length === 1 ? '' : 's') +
        (cachedPrefixes.length ? ' + ' + cachedPrefixes.length + ' folder' + (cachedPrefixes.length === 1 ? '' : 's') : ''));
    } catch(e) {
      document.getElementById('blobListTbody').innerHTML =
        '<tr class="empty-row"><td colspan="6" style="color:var(--color-danger);">Error: ' + esc(e.message) + '</td></tr>';
      showStatus('blob', 'error', '✗ ' + e.message);
    }
    document.getElementById('blobListLoading').style.display = 'none';
    // Same reasoning as loadContainers — let the page stay where it is
    // so the parent (containers / accounts) stays in view for one-click
    // pivots instead of scrolling away.
  }

  function renderBlobTable(filter) {
    var tbody = document.getElementById('blobListTbody');
    var rows = [];
    var total = 0;
    var lc = (filter || '').toLowerCase();

    // Virtual folders first — no severity attached, they're navigation
    // affordances. Stay above files because operators expect drill-down
    // grouping before flat listing.
    cachedPrefixes.forEach(function(p) {
      var name = shortName(p.Name, currentPrefix);
      if (lc && name.toLowerCase().indexOf(lc) === -1) return;
      total++;
      rows.push('<tr>' +
        '<td><a href="#" onclick="blobNavBlobs(\'' + esc(p.Name) + '\');return false" style="text-decoration:none;font-weight:600;">' + esc(name) + '</a></td>' +
        '<td class="dim">—</td><td class="dim">Folder</td><td class="dim">—</td><td class="dim">—</td><td class="dim">—</td>' +
      '</tr>');
    });

    // Files — sort by severity desc (sensitive findings float to top).
    var sortedBlobs = sortBySeverity(gStorageExplorerData.currentBlobs.slice(), storageBlobSev, 'Name');
    sortedBlobs.forEach(function(b) {
      var name = shortName(b.Name, currentPrefix);
      if (lc && name.toLowerCase().indexOf(lc) === -1) return;
      total++;
      var dlUrl = '/api/blob/download?tokenId=' + encodeURIComponent(tokenId()) +
        '&account=' + encodeURIComponent(currentAccount.name) +
        '&container=' + encodeURIComponent(currentContainer) +
        '&blob=' + encodeURIComponent(b.Name);
      var sev = storageBlobSev(b);
      var rowCls = entraRowCls(sev);
      var nFindings = (b.findings || []).length;
      var findingsCell = nFindings > 0
        ? '<span class="entra-badge entra-badge-danger" title="' + esc((b.findings || []).map(function(f){return f.type;}).join(', ')) + '">' + nFindings + ' SECRET' + (nFindings === 1 ? '' : 'S') + '</span>'
        : '<span class="dim small">—</span>';
      // Per the spec the secrets chip sits next to the blob name itself,
      // and findings count column reinforces it. Both render side by
      // side so a scan-back operator can sort + diff quickly.
      var nameCell = '<b>' + esc(name) + '</b>';
      if (nFindings > 0) {
        nameCell += ' <span class="entra-badge entra-badge-danger" title="' + esc((b.findings || []).map(function(f){return f.type;}).join(', ')) + '">SECRETS</span>';
      }
      rows.push('<tr' + (rowCls ? ' class="' + rowCls + '"' : '') + ' title="' + esc(b.Name) + '">' +
        '<td>' + nameCell + '</td>' +
        '<td class="dim">' + formatBytes(b.ContentLength) + '</td>' +
        '<td class="dim">' + esc(b.ContentType || '—') + '</td>' +
        '<td class="dim">' + (b.LastModified ? fmtDate(b.LastModified) : '<span class="dim">—</span>') + '</td>' +
        '<td>' + findingsCell + '</td>' +
        '<td>' +
          '<button class="btn-ghost btn-sm" onclick="blobViewFile(\'' + esc(b.Name).replace(/'/g, '\\\'') + '\')" title="View + scan">View</button> ' +
          '<a class="btn-ghost btn-sm" href="' + esc(dlUrl) + '" style="text-decoration:none;" title="Download">Get</a>' +
        '</td>' +
      '</tr>');
    });

    if (rows.length === 0) {
      tbody.innerHTML = emptyRow(6, 'No blobs found at this path.');
    } else {
      tbody.innerHTML = rows.join('');
    }
    document.getElementById('blobListCount').textContent = total;
  }

  // Search / filter
  document.getElementById('blobSearch').addEventListener('input', function() {
    renderBlobTable(this.value);
  });

  // ── View blob content + sensitive scan ──────────────────────
  window.blobViewFile = async function(blobName) {
    var b = gStorageExplorerData.currentBlobs.find(function(x) { return x.Name === blobName; });
    if (!b) return;
    document.getElementById('blobViewTitle').textContent = shortName(b.Name, currentPrefix);
    document.getElementById('blobViewLoading').style.display = '';
    document.getElementById('blobViewContent').textContent = '';
    document.getElementById('blobViewMeta').textContent = '';
    document.getElementById('blobViewFindings').style.display = 'none';
    document.getElementById('blobViewFindings').innerHTML = '';
    viewCard.style.display = '';
    viewCard.scrollIntoView({ behavior: 'smooth', block: 'start' });
    try {
      var resp = await fetch('/api/blob/view', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tokenId: tokenId(),
          accountName: currentAccount.name,
          containerName: currentContainer,
          blobName: b.Name
        })
      });
      if (!resp.ok) throw new Error('HTTP ' + resp.status + ' — ' + (await resp.text() || 'no body'));
      var data = await resp.json();
      if (data && data.error) throw new Error(data.error);
      if (data == null) data = {};
      var meta = formatBytes(data.size) + '  •  ' + (data.contentType || 'unknown');
      if (data.truncated) meta += '  •  (truncated to 1 MB)';
      document.getElementById('blobViewMeta').textContent = meta;
      document.getElementById('blobViewContent').textContent = data.content;

      // Run the sensitive scan against the content we just fetched.
      // The Go scanner runs over Logic Apps action I/O; we re-implement
      // the same regex set inline so blobs are markers-equivalent.
      var findings = scanForSensitiveData(data.content || '');
      var key = blobFindingKey(currentAccount.name, currentContainer, b.Name);
      gBlobFindings[key] = findings;
      b.findings = findings;
      if (findings.length) {
        var fHtml = '<span class="entra-badge entra-badge-danger">' + findings.length + ' SENSITIVE FINDING' + (findings.length === 1 ? '' : 'S') + '</span> ';
        fHtml += findings.slice(0, 8).map(function(f) {
          return '<span class="entra-badge entra-badge-warn" title="' + esc(f.context) + '">' + esc(f.type) + '</span>';
        }).join(' ');
        if (findings.length > 8) fHtml += ' <span class="dim small">+' + (findings.length - 8) + ' more</span>';
        var fEl = document.getElementById('blobViewFindings');
        fEl.innerHTML = fHtml;
        fEl.style.display = 'block';
      }
      // Re-render the list so the row marker + sort updates after the
      // scan rather than waiting for the next navigation.
      renderBlobTable(document.getElementById('blobSearch').value);
    } catch(e) {
      document.getElementById('blobViewContent').textContent = 'Error: ' + e.message;
    }
    document.getElementById('blobViewLoading').style.display = 'none';
  };

  // Close viewer
  document.getElementById('blobViewClose').addEventListener('click', function() {
    viewCard.style.display = 'none';
  });

  // ── Click-to-detail (Entra parity) ──────────────────────────
  // The shared handler in app.js is scoped to #sec-entra. We add an
  // analogous one scoped to #sec-blobbrowser so the Accounts table
  // gets the same expansion behaviour.
  var __seExpandedKey = null;
  document.addEventListener('click', function(e) {
    var tr = e.target.closest('#sec-blobbrowser tr[data-row-id]');
    if (!tr) return;
    if (e.target.closest('button, a, [onclick]')) return;
    var rowId = tr.dataset.rowId;
    var cat = tr.dataset.cat;
    var tbody = tr.parentElement;
    var key = cat + ':' + rowId;

    tbody.querySelectorAll('tr.entra-detail-row').forEach(function(d) { d.remove(); });
    tbody.querySelectorAll('tr.entra-row-selected').forEach(function(r) { r.classList.remove('entra-row-selected'); });

    if (__seExpandedKey === key) { __seExpandedKey = null; return; }
    __seExpandedKey = key;
    tr.classList.add('entra-row-selected');

    var html = storageExplorerDetailFor(cat, rowId);
    if (!html) { __seExpandedKey = null; tr.classList.remove('entra-row-selected'); return; }

    var detailTr = document.createElement('tr');
    detailTr.className = 'entra-detail-row';
    var td = document.createElement('td');
    td.colSpan = tr.children.length;
    td.innerHTML = html;
    detailTr.appendChild(td);
    tr.after(detailTr);
  });

  // Renders the account expansion: containers summary + public-access
  // flag + raw properties. Containers list is only present after the
  // operator drills in once; before that we just show the ARM-level
  // properties + a hint to browse.
  function storageExplorerDetailFor(cat, rowId) {
    if (cat !== 'storageexplorer') return null;
    var a = gStorageExplorerData.accounts.find(function(x) { return x.name === rowId; });
    if (!a) return null;
    var props = a.properties || {};
    var enc = props.encryption || {};
    var html = '<div class="entra-detail-content">';
    html += '<h4>' + esc(a.name) + '</h4>';
    html += '<dl class="entra-detail-kv">';
    html += '<dt>id</dt><dd><code>' + esc(a.id || '') + '</code></dd>';
    html += '<dt>location</dt><dd>' + esc(a.location || '—') + '</dd>';
    html += '<dt>kind</dt><dd>' + esc(a.kind || '—') + '</dd>';
    html += '<dt>resource group</dt><dd>' + esc(a.resourceGroup || '—') + '</dd>';
    html += '<dt>subscription</dt><dd><code>' + esc(a.subscriptionId || '—') + '</code></dd>';
    html += '<dt>blob endpoint</dt><dd><code>' + esc((props.primaryEndpoints && props.primaryEndpoints.blob) || '—') + '</code></dd>';
    html += '<dt>https only</dt><dd>' + (props.supportsHttpsTrafficOnly === false ? '<span class="entra-badge entra-badge-warn">NO</span>' : 'yes') + '</dd>';
    html += '<dt>allow blob public access</dt><dd>' + (props.allowBlobPublicAccess
      ? '<span class="entra-badge entra-badge-danger">YES</span>'
      : 'no') + '</dd>';
    html += '<dt>encryption key source</dt><dd>' + esc(enc.keySource || '—') + '</dd>';
    html += '</dl>';

    // Public-access flag summary + containers info.
    var summary = a.containerSummary;
    if (summary) {
      var bits = [];
      if (summary.failed) {
        bits.push('<span class="entra-badge entra-badge-warn">CONTAINER ENUM FAILED</span>');
      } else {
        bits.push('<span class="entra-badge">' + summary.count + ' container' + (summary.count === 1 ? '' : 's') + '</span>');
        if (summary.hasPublic) bits.push('<span class="entra-badge entra-badge-danger">ANONYMOUS CONTAINERS</span>');
      }
      html += '<div class="entra-detail-meta"><span class="dim">From last browse:</span> ' + bits.join(' ') + '</div>';
    } else {
      html += '<div class="entra-detail-meta"><span class="dim">Click <b>Browse</b> to enumerate containers.</span></div>';
    }
    html += '</div>';
    return html;
  }
})();

/* ════════════════════════════════════════════════════════════════════
   INIT
   ════════════════════════════════════════════════════════════════════ */
loadTokens();

/* ── Entra master "Enumerate All" button ─────────────────── */
(function() {
  // Expose the Users renderFn so rerenderUsers can call it after a late
  // roles enumeration. We do this by capturing the renderFn used inside
  // runUsersEnum (which we can't easily get at), so instead route through a
  // tiny shim that just calls runGraphSection with the same config a second
  // time but skipping the fetch — we just call its renderFn directly. The
  // simplest implementation: stash the renderer when runUsersEnum first runs.
  window.entraRenderUsers = function(rows) {
    // Build a temporary cfg matching runUsersEnum's renderFn signature, but
    // we don't actually have a handle to it. Cheapest: re-call the original
    // renderFn by triggering runUsersEnum again — but that costs a fetch.
    // Pragmatic shortcut: trigger runUsersEnum only if rolesByOid changed
    // after the initial users render. doEnumerateAll already handles parallel
    // results so we just re-call runUsersEnum once more if needed.
    // To avoid double-fetch, set a flag.
    if (window._entraUsersRefetchInFlight) return;
    window._entraUsersRefetchInFlight = true;
    runUsersEnum().finally(function() { window._entraUsersRefetchInFlight = false; });
  };
  var btn = document.getElementById('entraEnumerateAllBtn');
  if (btn) btn.addEventListener('click', function() { doEnumerateAll(); });
})();

/* ════════════════════════════════════════════════════════════════════
   RESOURCES PAGE — inline reference docs (no backend, no fetch).
   Each topic is an entry in DOCS with title + markdown body. Add new
   ones by appending. Lightweight md-to-html renderer below.
   ──────────────────────────────────────────────────────────────────── */
(function initResources() {
  var nav    = document.getElementById('resourcesNav');
  var body   = document.getElementById('resourcesBody');
  var search = document.getElementById('resourcesSearch');
  var clear  = document.getElementById('resourcesSearchClear');
  if (!nav || !body) return;

  // One entry per nav section. Bucket drives chip colour + sidebar
  // item rail; group is the sidebar header. No OPSEC doctrine here —
  // each doc covers what runs during enumeration, what to expect in
  // the UI, and a few light considerations.
  var DOCS = [
    { key: 'tokens', bucket: 'workflow', group: 'Auth', title: 'Tokens', body:
      '## Tokens\nThree ways to land a refresh token in the stored list.\n\n' +
      '### Functions\n' +
      '* **Device Code Phishing** — POSTs `/devicecode/start` against the chosen FOCI client + tenant + scope, polls `/devicecode/poll` until the user finishes auth, persists the resulting refresh token.\n' +
      '* **Add Token** — drop a known refresh token directly. Hits `/api/tokens` POST; the server exchanges once against Graph `.default` to derive the access token + label.\n' +
      '* **FOCI Exchange** — trade a stored refresh token for a new one against a different client id, same user identity. Useful when you have Azure CLI scopes but need Microsoft Graph PowerShell quota.\n\n' +
      '### What to expect\n' +
      '* Device code: a `prompt URL` + `user-code` pair under the form. Share the URL with the target; the polling loop completes silently once they finish.\n' +
      '* Each stored token shows up in the left rail with a label, scope chip, expiry countdown, and a Set Active button.\n' +
      '* The Active token drives every other page — switching it on this page switches what Entra / Compute / KV / Storage / Logic Apps see.\n\n' +
      '### Considerations\n' +
      '* Quota differs per client id. Developer clients (`Microsoft Graph PowerShell`, `Azure CLI`, `Azure PowerShell`) get the high-quota tier; productivity clients (Office, Teams, OneDrive Sync, Outlook Desktop) share a low tier and will `429` on bulk Graph reads.\n' +
      '* Scope on Add Token is stored verbatim — if you exchange for `vault.azure.net/.default`, downstream recon flows can reuse that token instead of minting fresh.'
    },
    { key: 'certauth', bucket: 'workflow', group: 'Auth', title: 'Cert (PFX)', body:
      '## Cert (PFX)\nOAuth 2.0 client credentials flow signed with a PFX certificate — mints an app-registration access token without a user identity.\n\n' +
      '### Functions\n' +
      '* `auth.ExchangePFXForToken(pfxBytes, password, tenant, client, scope)` — parses the PFX, builds + signs a client-assertion JWT, hits the token endpoint, returns access + refresh + expiry.\n' +
      '* Result lands in the stored token list with the supplied Label (auto-derived if blank).\n\n' +
      '### Inputs\n' +
      '* **PFX file** — exported app registration cert (private key required; .pfx or .p12).\n' +
      '* **PFX password** — blank if not protected.\n' +
      '* **Client ID** + **Tenant ID** — the app registration\'s appId + tenant.\n' +
      '* **Scope** — preset (ARM / Graph / Key Vault / Storage) or custom resource.\n\n' +
      '### Manual Commands card\n' +
      'Below the form, ready-to-paste equivalents update as you fill the form:\n' +
      '* `Connect-MgGraph -ClientId <appid> -TenantId <tid> -CertificateThumbprint <thumb>`\n' +
      '* `Connect-AzAccount -ServicePrincipal -CertificateThumbprint <thumb> ...`\n' +
      '* Raw REST `Invoke-RestMethod` against the token endpoint.\n\n' +
      'Useful when the engagement prefers PowerShell evidence over the embedded UI.'
    },
    { key: 'entra', bucket: 'analysis', group: 'Microsoft Graph', title: 'Entra ID', body:
      '## Entra ID\nMicrosoft Graph directory enumeration. One **Enumerate All** button kicks every sub-tab in parallel.\n\n' +
      '### Functions\n' +
      '* **Users** — `/users` with `signInActivity`, MFA + risk state.\n' +
      '* **Service Principals** — `/servicePrincipals` with publisher domain, app role assignments, sign-in audience.\n' +
      '* **Groups** — `/groups` with type (security / M365 / dynamic), owner + member counts.\n' +
      '* **Directory Roles** — `/directoryRoles` + per-role `/members`, flagging high-priv (Global Admin, Privileged Role Admin, App Admin).\n' +
      '* **Devices** — `/devices` with OS, trust type, compliance, BitLocker keys when readable.\n' +
      '* **Applications** — `/applications` with required resource access, redirect URIs, key/secret credentials.\n' +
      '* **Conditional Access** — `/identity/conditionalAccess/policies` (requires Policy.Read.All).\n' +
      '* **Admin Units** — `/directory/administrativeUnits` + scoped role assignments.\n' +
      '* **Group Owners** — denormalized owner-of-group view across the groups query.\n' +
      '* **OAuth2 Grants** — `/oauth2PermissionGrants` (consented delegated scopes).\n' +
      '* **External Apps** — applications hosted in other tenants but consented here.\n' +
      '* **Shadow Admins** — synthesized from groups + grants + dangerous app permissions.\n' +
      '* **Tenant Policy** — `/policies/authorizationPolicy` (default-user permissions, invite restrictions, SSPR state).\n\n' +
      '### Most Interesting\nFirst tab. Aggregates critical + high findings from every Post-Auth section (KV expired secrets, Storage public access, Compute Owner roles, Entra shadow admins) into one prioritized list. Click any finding to jump to its source row.\n\n' +
      '### Considerations\n' +
      '* Each tab calls Graph independently; a partial run shows partial results (the status strip per category reflects what succeeded).\n' +
      '* CAPs + Audit + Policy tabs need broader scopes than `Directory.Read.All` — pick the matching scope preset on the Device Code form.'
    },
    { key: 'onedrive', bucket: 'loot', group: 'Microsoft Graph', title: 'OneDrive', body:
      '## OneDrive\nLists files on the signed-in user\'s drive that the active token can read.\n\n' +
      '### Functions\n' +
      '* `/me/drive/root/children` (then recursive `/items/{id}/children` per folder when "Enumerate folders" is checked) — file metadata.\n' +
      '* `/me/drive/items/{id}/content` — inline preview proxied through the backend (text + small images render in the viewer; binaries download).\n\n' +
      '### What to expect\n' +
      '* Filterable table: Name, Type, Size, Last Modified, View, Download.\n' +
      '* View opens the inline preview; Download streams the raw bytes through the proxy so the browser never sees the user\'s SharePoint cookie.\n\n' +
      '### Considerations\n' +
      '* Limited to the signed-in user\'s drive — for shared / org-wide drives use a token with broader Sites.Read.All / Files.Read.All scopes (FOCI-swap to Graph PowerShell can help).\n' +
      '* A productivity-client token (Office / Teams / OneDrive Sync) typically sees more file content than a CLI token because of consented scopes.'
    },
    { key: 'compute', bucket: 'enum', group: 'Azure Resource Manager', title: 'Compute', body:
      '## Compute\nWalks every subscription the principal can see, lists every ARM resource, classifies the effective permissions per resource into severity buckets.\n\n' +
      '### Functions\n' +
      '* `arm.ListAllSubscriptions(armToken)` — every subscription, not just the first.\n' +
      '* `arm.ListResources(armToken, subID)` — per-subscription full resource list (paginated through `nextLink`).\n' +
      '* `enum.AnalyzePermissions(armToken, resourceID)` — per-resource permission lookup against `/providers/Microsoft.Authorization/permissions`.\n' +
      '* `enum.OverallRisk(perms)` — bucketizes into critical / high / medium / low.\n\n' +
      '### Risk model\n' +
      '* **Critical** — pivotable permissions on a credential-bearing resource (`listKeys/action` on Storage, `secrets/read` on KV, `Owner` on a subscription).\n' +
      '* **High** — write / management permissions short of ownership (`runCommand/action` on a VM, `regenerateKey` on App Insights).\n' +
      '* **Medium** — read-only access to a sensitive resource.\n' +
      '* **Low** — generic metadata read.\n\n' +
      '### What to expect\n' +
      '* Sorted by severity bucket, then alpha by name. Risk column is a colored bubble; click any row to expand the per-bucket permission list.\n' +
      '* Top of the page shows count chips: Total / Critical / High / Medium / Low / Admin (Owner).\n\n' +
      '### Considerations\n' +
      '* Large tenants take a while — each resource needs its own `permissions` call. Streaming log shows progress; partial runs are still useful.\n' +
      '* `Hide low-risk` is on by default. Uncheck to see metadata-only finds.'
    },
    { key: 'kv', bucket: 'loot', group: 'Azure Resource Manager', title: 'Key Vault', body:
      '## Key Vault\nTwo-phase recon across every subscription the principal can see.\n\n' +
      '### Functions\n' +
      '* **Phase 1 — ARM** — `arm.ListAllSubscriptions` then `arm.ListVaults(armToken, subID)` per subscription. Flags soft-delete + purge-protection. RBAC check via `arm.GetRBACPermissions`.\n' +
      '* **Phase 2 — Data plane** — `kv.ListSecrets(kvToken, vaultURI)` + `kv.ListCerts(kvToken, vaultURI)`. For vaults where the principal has the data-plane role, dumps values and exports certs as PFX (private key) + PEM + raw base64 to the Output Path.\n\n' +
      '### Severity\n' +
      '* **Critical** — secrets without expiry on a readable vault.\n' +
      '* **High** — large vault (>20 secrets) where everything is reachable.\n' +
      '* **Medium** — expired secrets sitting around (vault looks unmaintained).\n\n' +
      '### Loot output\nAll dump artifacts land server-side under `./loot/kv/` (relative to the `azprowl.exe` working directory). No UI knob for this — the path is fixed so multiple runs deposit into one predictable tree. Per-vault files:\n' +
      '* `<vault>-secrets.txt` — name + value + content type + expiry.\n' +
      '* `<vault>-<cert>-export.pfx` — full cert + private key (sensitive — handle accordingly).\n' +
      '* `<vault>-<cert>.pem` — PEM-encoded variant.\n' +
      '* `<vault>-<cert>-raw.b64` — raw base64 for unknown content types.\n\n' +
      '### Considerations\n' +
      '* Requires two distinct tokens (ARM + KV data-plane). The recon flow mints both via `auth.ExchangeAndAnnounce` from the active refresh token; cached scope tokens are reused if present.\n' +
      '* Some vaults disable data-plane access entirely; Phase 2 logs the 403 and continues to the next vault.'
    },
    { key: 'storage', bucket: 'loot', group: 'Azure Resource Manager', title: 'Storage', body:
      '## Storage\nStorage accounts + containers + blobs. Single unified view: the accounts table is the entry point; each row has a **Browse** button that opens the blob browser cards inline below.\n\n' +
      '### Loot output\nServer-side dumps land under `./loot/storage/` (relative to the `azprowl.exe` working directory). Per-account `<account>-storage.txt` summaries plus any blob bodies the operator downloads via the blob browser. Same `./loot/...` tree the Key Vault recon writes into.\n\n' +
      '### Functions\n' +
      '* `arm.ListStorageAccounts(armToken, subID)` per subscription — account properties, public-access flags, HTTPS-only, encryption.\n' +
      '* `storage.ListContainers(storageToken, account)` — public-access level per container.\n' +
      '* `storage.ListBlobs(storageToken, account, container, prefix)` — blob name, size, content type, last modified.\n' +
      '* `storage.GetBlobContent(...)` — text-blob preview proxied through the backend; sensitive-data scanner runs over the content.\n\n' +
      '### Findings flagged\n' +
      '* **Critical** — public blob access enabled AND at least one container is publicly readable (anonymous reads actually work).\n' +
      '* **High** — account-level public access enabled but no container opts in yet.\n' +
      '* **Medium** — `supportsHttpsTrafficOnly` is false (cleartext credentials in transit).\n\n' +
      '### Sensitive-data scanner\nRuns over previewed blobs only. Flags: AWS keys, Azure storage keys, bearer tokens, connection strings, private keys (`BEGIN RSA/EC/OPENSSH`), passwords in JSON/YAML config.\n\n' +
      '### Considerations\n' +
      '* The Browse action is lazy — clicking it does the container list call right then. Big accounts can take a few seconds.\n' +
      '* `Enumerate blobs in containers` checkbox is OFF by default. Turning it on causes a `ListBlobs` per container — slow on a large account but populates the per-blob table.'
    },
    { key: 'logicapps', bucket: 'analysis', group: 'Azure Resource Manager', title: 'Logic Apps', body:
      '## Logic Apps\nLists every Logic App across subscriptions. Per app: trigger config, run history (lazy-loaded on click), per-action input/output with sensitive-data flagging.\n\n' +
      '### Functions\n' +
      '* `arm.ListLogicApps(armToken, subID)` per subscription.\n' +
      '* `arm.GetLogicAppDefinition(armToken, resourceID)` — full workflow definition (triggers, actions, connections, managed identity).\n' +
      '* `arm.ListWorkflowRuns(armToken, resourceID)` — recent run history with status + duration.\n' +
      '* `arm.GetRunActions(armToken, runID)` — per-action input + output payloads.\n' +
      '* `enum.ScanSensitive(payload)` — regex sweep for API keys, passwords, bearer tokens, connection strings, tenant ids, app ids, usernames.\n\n' +
      '### What to expect\n' +
      '* Chips per workflow: trigger type, Designer link, Run History link, Public Trigger flag, Managed Identity flag.\n' +
      '* Click a workflow row → run history table. Click a run → per-action expansion with redacted-by-default payloads. Click an action → reveals the matching findings.\n\n' +
      '### Severity\n' +
      '* **Critical** — public trigger + managed identity (any caller can mint tokens for the assigned identity).\n' +
      '* **High** — managed identity attached.\n' +
      '* **Medium** — public trigger without identity attachment.\n\n' +
      '### Considerations\n' +
      '* Run history calls are gated behind the click; the initial enum just lists workflows. Operators wanting fast first-pass results don\'t pay the run-history cost upfront.'
    },
  ];

  function md(src) {
    var html = (src || '')
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    html = html.replace(/`([^`]+)`/g, '<code>$1</code>');
    html = html.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    var lines = html.split('\n');
    var out = [], inList = false;
    for (var i = 0; i < lines.length; i++) {
      var ln = lines[i];
      if (/^### /.test(ln))      { if (inList) { out.push('</' + inList + '>'); inList = false; } out.push('<h3>' + ln.slice(4) + '</h3>'); continue; }
      if (/^## /.test(ln))       { if (inList) { out.push('</' + inList + '>'); inList = false; } out.push('<h2>' + ln.slice(3) + '</h2>'); continue; }
      if (/^# /.test(ln))        { if (inList) { out.push('</' + inList + '>'); inList = false; } out.push('<h1>' + ln.slice(2) + '</h1>'); continue; }
      if (/^\d+\.\s+/.test(ln))  { if (inList !== 'ol') { if (inList) out.push('</' + inList + '>'); out.push('<ol>'); inList = 'ol'; } out.push('<li>' + ln.replace(/^\d+\.\s+/, '') + '</li>'); continue; }
      if (/^\* /.test(ln))       { if (inList !== 'ul') { if (inList) out.push('</' + inList + '>'); out.push('<ul>'); inList = 'ul'; } out.push('<li>' + ln.slice(2) + '</li>'); continue; }
      if (ln.trim() === '')      { if (inList) { out.push('</' + inList + '>'); inList = false; } continue; }
      if (inList) { out.push('</' + inList + '>'); inList = false; }
      out.push('<p>' + ln + '</p>');
    }
    if (inList) out.push('</' + inList + '>');
    return out.join('\n');
  }

  // Sidebar lists docs grouped + searchable; body renders
  // the selected doc's markdown with bucket-colored H2 chip + a
  // dimmed group label as the kicker line.
  function esc(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }

  function renderSidebar(filter) {
    var q = (filter || '').toLowerCase().trim();
    var matches = q
      ? DOCS.filter(function(d) {
          var hay = (d.title + ' ' + d.group + ' ' + d.body).toLowerCase();
          return hay.indexOf(q) !== -1;
        })
      : DOCS;

    if (!matches.length) {
      nav.innerHTML = '<div class="resources-empty">No docs match "' + esc(q) + '"</div>';
      return;
    }

    // Bucket items into groups in DOCS order so the group labels follow
    // the operator's natural reading order through the sidebar.
    var groups = {};
    var groupOrder = [];
    matches.forEach(function(d) {
      if (!groups[d.group]) { groups[d.group] = []; groupOrder.push(d.group); }
      groups[d.group].push(d);
    });

    var current = body.getAttribute('data-key');
    nav.innerHTML = groupOrder.map(function(g) {
      return '<div class="resources-group">' +
        '<div class="resources-group-label">' + esc(g) +
          ' <span class="dim">' + groups[g].length + '</span></div>' +
        groups[g].map(function(d) {
          var on = d.key === current ? ' resources-item-on' : '';
          var snippet = '';
          if (q) {
            var bodyLow = d.body.toLowerCase();
            var idx = bodyLow.indexOf(q);
            if (idx >= 0) {
              var start = Math.max(0, idx - 25);
              var end = Math.min(d.body.length, idx + q.length + 60);
              var raw = d.body.slice(start, end).replace(/\s+/g, ' ').trim();
              snippet = '<div class="resources-item-snippet">…' + esc(raw) + '…</div>';
            }
          }
          return '<button type="button" class="resources-item' + on + ' resources-item--' + d.bucket +
            '" data-key="' + d.key + '">' +
            '<div class="resources-item-title">' + esc(d.title) + '</div>' +
            snippet +
            '</button>';
        }).join('') +
      '</div>';
    }).join('');
  }

  function render(key) {
    var doc = DOCS.find(function(d) { return d.key === key; }) || DOCS[0];
    body.setAttribute('data-key', doc.key);
    body.innerHTML =
      '<div class="resources-doc resources-doc--' + doc.bucket + '">' +
        '<header class="resources-doc-head">' +
          '<span class="resources-doc-chip resources-doc-chip--' + doc.bucket + '">' + esc(doc.bucket) + '</span>' +
          '<span class="resources-doc-group">' + esc(doc.group) + '</span>' +
          '<span class="resources-doc-dot">·</span>' +
          '<span class="resources-doc-title">' + esc(doc.title) + '</span>' +
        '</header>' +
        '<div class="resources-doc-body">' + md(doc.body) + '</div>' +
      '</div>';
    // Refresh sidebar so the active state moves.
    renderSidebar(search && search.value);
    try { localStorage.setItem('azp.resources.last', doc.key); } catch (_) {}
  }

  nav.addEventListener('click', function(e) {
    var b = e.target.closest('.resources-item');
    if (b) render(b.getAttribute('data-key'));
  });

  if (search) {
    search.addEventListener('input', function() {
      renderSidebar(search.value);
    });
  }
  if (clear) {
    clear.addEventListener('click', function() {
      if (search) { search.value = ''; renderSidebar(''); search.focus(); }
    });
  }

  var last = null;
  try { last = localStorage.getItem('azp.resources.last'); } catch (_) {}
  render(last || DOCS[0].key);
})();

