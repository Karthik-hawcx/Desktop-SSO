// Hawcx Agent — Dashboard frontend.
//
// Vanilla ES module. No framework. IPC via Tauri 2's window.__TAURI__
// global, which requires `withGlobalTauri: true` in tauri.conf.json
// (off by default in Tauri 2). If the global is missing, the script
// surfaces a banner instead of failing silently — that was the original
// failure mode (TypeError at load → no event handlers attached → tabs
// dead).
//
// Tabs: Status / Accounts / Logs / Diagnostics+TtBI.
// Idle auto-lock fires after IDLE_TIMEOUT_SECS of no input → calls the
// `dashboard_lock_and_hide` IPC command, which clears the universal
// presence cache + hides the window. Next open requires fresh Hello.

if (!window.__TAURI__ || !window.__TAURI__.core) {
  // Surface the failure visibly so the dashboard isn't a static
  // shell that doesn't say why. Inserts a banner above the tab list.
  const banner = document.createElement('div');
  banner.className = 'banner banner-warn';
  banner.style.margin = '16px 24px';
  banner.innerHTML =
    '<strong>Tauri IPC unavailable.</strong> ' +
    "<code>window.__TAURI__</code> is not present. " +
    "Set <code>withGlobalTauri: true</code> in <code>tauri.conf.json</code>'s <code>app</code> block, " +
    'rebuild the agent, and reopen the dashboard.';
  document.body.insertBefore(banner, document.body.firstChild);
  throw new Error('window.__TAURI__ missing — check withGlobalTauri config');
}

const invoke = window.__TAURI__.core.invoke;
const IDLE_TIMEOUT_SECS = 5 * 60;
const STATUS_POLL_MS = 1000;
const LOGS_POLL_MS = 2000;

// ---------- tabs ----------

const tabs = document.querySelectorAll('[role="tab"]');
const panels = document.querySelectorAll('[role="tabpanel"]');

function activateTab(id) {
  tabs.forEach((t) => {
    const selected = t.dataset.target === id;
    t.setAttribute('aria-selected', selected ? 'true' : 'false');
  });
  panels.forEach((p) => {
    p.classList.toggle('active', p.dataset.tab === id);
  });
}
tabs.forEach((t) =>
  t.addEventListener('click', () => activateTab(t.dataset.target)),
);

// Keyboard navigation: arrow keys move within the tab list (ARIA pattern)
document.querySelector('[role="tablist"]').addEventListener('keydown', (e) => {
  const order = Array.from(tabs);
  const i = order.indexOf(document.activeElement);
  if (i < 0) return;
  if (e.key === 'ArrowRight') order[(i + 1) % order.length].focus();
  if (e.key === 'ArrowLeft') order[(i - 1 + order.length) % order.length].focus();
  if (e.key === 'Enter' || e.key === ' ') document.activeElement.click();
});

// ---------- idle auto-lock ----------

let idleTimer;
function resetIdle() {
  clearTimeout(idleTimer);
  idleTimer = setTimeout(async () => {
    try {
      await invoke('dashboard_lock_and_hide');
    } catch (e) {
      console.error('[dashboard] lock_and_hide failed', e);
    }
  }, IDLE_TIMEOUT_SECS * 1000);
}
['keydown', 'pointerdown', 'pointermove', 'wheel'].forEach((evt) =>
  document.addEventListener(evt, resetIdle, { passive: true }),
);
resetIdle();

// Escape key closes the window (counts as an input → resets the timer)
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    invoke('dashboard_lock_and_hide').catch(() => {});
  }
});

// ---------- helpers ----------

function fmtRelative(nowMs, pastMs) {
  if (!pastMs || pastMs <= 0 || nowMs <= pastMs) return '—';
  const dSec = Math.floor((nowMs - pastMs) / 1000);
  if (dSec < 60) return 'just now';
  const m = Math.floor(dSec / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  const d = Math.floor(h / 24);
  if (d < 7) return `${d}d ago`;
  const dt = new Date(pastMs);
  return dt.toISOString().slice(0, 10);
}

function shortId(s) {
  if (!s) return '—';
  return s.length <= 10 ? s : s.slice(0, 8) + '…';
}

function levelOfLine(line) {
  // tracing's compact format starts each line with a timestamp, then a
  // level token like " INFO" / " WARN" / "ERROR". Sniff the first token
  // we recognize.
  if (line.includes(' ERROR ')) return 'error';
  if (line.includes(' WARN ')) return 'warn';
  if (line.includes(' DEBUG ')) return 'debug';
  if (line.includes(' TRACE ')) return 'trace';
  return 'info';
}

// ---------- status tab ----------

const statusEls = {
  topbarVersion: document.getElementById('topbar-version'),
  topbarBind: document.getElementById('topbar-bind'),
  topbarTpm: document.getElementById('topbar-tpm'),
  banner: document.getElementById('tpm-banner'),
  precondI: document.getElementById('precond-i'),
  precondII: document.getElementById('precond-ii'),
  precondIIDetail: document.getElementById('precond-ii-detail'),
  precondIII: document.getElementById('precond-iii'),
  precondIIIDetail: document.getElementById('precond-iii-detail'),
  cards: document.querySelectorAll('.card.precondition'),
  events: document.getElementById('status-events'),
  cProfile: document.getElementById('c-profile'),
  cKdf: document.getElementById('c-kdf'),
  cWrap: document.getElementById('c-wrap'),
  cSig: document.getElementById('c-sig'),
  cKex: document.getElementById('c-kex'),
  cDfp: document.getElementById('c-dfp'),
  cSplit: document.getElementById('c-split'),
};

async function refreshStatus() {
  try {
    const h = await invoke('dashboard_health');
    const tpm = h.preconditions.tpm;

    // Top bar
    statusEls.topbarVersion.textContent = `v${h.version}`;
    // Read the bind from /v1/health rather than hardcoding the port:
    // HAWCX_AGENT_PORT is configurable, and a non-default port should
    // render correctly here.
    statusEls.topbarBind.textContent = h.bind ?? '127.0.0.1:?';
    statusEls.topbarTpm.textContent = tpm.available ? 'TPM ready' : 'TPM unavailable';
    statusEls.topbarTpm.className = `pill ${tpm.available ? 'tpm-ready' : 'tpm-unavailable'}`;

    // Banner
    statusEls.banner.hidden = tpm.available;

    // Cards
    statusEls.cards[0].className = 'card precondition ready';
    statusEls.precondI.textContent = 'READY';

    const helloAge = h.preconditions.last_hello_age_seconds;
    const helloOk = helloAge !== null && helloAge !== undefined;
    statusEls.cards[1].className = `card precondition ${helloOk ? 'ready' : 'warn'}`;
    statusEls.precondII.textContent = helloOk ? 'VERIFIED' : 'AWAITING';
    statusEls.precondIIDetail.textContent = helloOk
      ? `last presence ${helloAge}s ago (60s TTL)`
      : 'no Hello within last 60s presence TTL';

    statusEls.cards[2].className = `card precondition ${tpm.ready_to_sign ? 'ready' : tpm.available ? 'warn' : 'fail'}`;
    statusEls.precondIII.textContent = tpm.ready_to_sign ? 'BOUND' : tpm.available ? 'IDLE' : 'UNAVAILABLE';
    statusEls.precondIIIDetail.textContent = tpm.available
      ? `${tpm.provider} · export_policy=${tpm.export_policy}`
      : 'No NCrypt RealBackend installed at startup.';

    // Constants strip
    const p = h.preconditions.profile;
    statusEls.cProfile.textContent = p.profile;
    statusEls.cKdf.textContent = p.kdf;
    statusEls.cWrap.textContent = p.wrap;
    statusEls.cSig.textContent = p.sig;
    statusEls.cKex.textContent = p.kex;
    statusEls.cDfp.textContent = p.dfp_version;
    statusEls.cSplit.textContent = p.split;

    // Recent events
    try {
      const lines = await invoke('dashboard_log_tail', { maxLines: 10 });
      statusEls.events.innerHTML = '';
      for (const line of lines) {
        const span = document.createElement('span');
        span.className = `log-line ${levelOfLine(line)}`;
        span.textContent = line + '\n';
        statusEls.events.appendChild(span);
      }
      if (lines.length === 0) {
        statusEls.events.textContent = '(no events yet)';
      }
    } catch (e) {
      statusEls.events.textContent = `(log read failed: ${e})`;
    }
  } catch (e) {
    console.error('[dashboard] health refresh failed', e);
  }
}

// ---------- accounts tab ----------

const accountsEls = {
  search: document.getElementById('accounts-search'),
  count: document.getElementById('accounts-count'),
  tbody: document.getElementById('accounts-tbody'),
};

let accountsCache = [];

async function refreshAccounts() {
  try {
    accountsCache = await invoke('dashboard_list_accounts');
    renderAccounts();
  } catch (e) {
    accountsEls.tbody.innerHTML = `<tr><td colspan="6" class="muted center">load failed: ${e}</td></tr>`;
  }
}

function renderAccounts() {
  const filter = accountsEls.search.value.toLowerCase();
  const rows = accountsCache.filter((a) => a.email.toLowerCase().includes(filter));
  accountsEls.count.textContent = `${rows.length} ${rows.length === 1 ? 'account' : 'accounts'}`;

  if (rows.length === 0) {
    accountsEls.tbody.innerHTML = `<tr><td colspan="6" class="muted center">${
      accountsCache.length === 0 ? '(no accounts enrolled)' : '(no matches)'
    }</td></tr>`;
    return;
  }

  const now = Date.now();
  accountsEls.tbody.innerHTML = '';
  for (const a of rows) {
    const tr = document.createElement('tr');
    const phase = a.tpm_key_handle_name ? 'A.4' : 'A.3.1';
    tr.innerHTML = `
      <td>${a.email}</td>
      <td title="${a.config_id}">${shortId(a.config_id)}</td>
      <td><span class="phase-pill ${phase === 'A.4' ? 'a4' : 'a31'}">${phase}</span></td>
      <td>${fmtRelative(now, a.last_used_at_ms)}</td>
      <td>${fmtRelative(now, a.enrolled_at_ms)}</td>
      <td class="actions-col">
        <button type="button" data-action="probe-meta" data-cfg="${a.config_id}" data-email="${a.email}">Probe meta</button>
        <button type="button" data-action="forget" data-cfg="${a.config_id}" data-email="${a.email}">Forget</button>
      </td>
    `;
    accountsEls.tbody.appendChild(tr);
  }
}

accountsEls.search.addEventListener('input', renderAccounts);

accountsEls.tbody.addEventListener('click', async (e) => {
  const btn = e.target.closest('button[data-action]');
  if (!btn) return;
  const cfg = btn.dataset.cfg;
  const email = btn.dataset.email;
  if (btn.dataset.action === 'forget') {
    if (!confirm(`Forget ${email}? This wipes the on-disk record and TPM key. The IDP-side trust survives.`)) return;
    btn.disabled = true;
    try {
      await invoke('dashboard_forget_account', { configId: cfg, email });
      await refreshAccounts();
    } catch (err) {
      alert(`Forget failed: ${err}`);
      btn.disabled = false;
    }
  } else if (btn.dataset.action === 'probe-meta') {
    try {
      const res = await invoke('dashboard_probe_meta_sidecar', { configId: cfg, email });
      const row = document.querySelector('tr[data-probe="meta-sidecar"] .probe-result');
      const probeBtn = document.querySelector('tr[data-probe="meta-sidecar"] [data-action="probe-meta-sidecar"]');
      probeBtn.disabled = false;
      probeBtn.textContent = 'Re-run';
      probeBtn.dataset.cfg = cfg;
      probeBtn.dataset.email = email;
      row.className = 'probe-result info';
      row.textContent = `${res.fields.length} plaintext fields. ${res.explanation.slice(0, 120)}…`;
      activateTab('diagnostics');
    } catch (err) {
      alert(`Probe failed: ${err}`);
    }
  }
});

// ---------- logs tab ----------

const logsEls = {
  search: document.getElementById('logs-search'),
  pane: document.getElementById('logs-pane'),
  reveal: document.getElementById('logs-reveal'),
  filters: document.querySelectorAll('[data-level]'),
};

let logLinesCache = [];

async function refreshLogs() {
  try {
    logLinesCache = await invoke('dashboard_log_tail', { maxLines: 200 });
    renderLogs();
  } catch (e) {
    logsEls.pane.textContent = `(log read failed: ${e})`;
  }
}

function renderLogs() {
  const allowed = new Set();
  logsEls.filters.forEach((f) => {
    if (f.checked) allowed.add(f.dataset.level.toLowerCase());
  });
  const search = logsEls.search.value.toLowerCase();

  const filtered = logLinesCache.filter((line) => {
    const lvl = levelOfLine(line);
    if (!allowed.has(lvl)) return false;
    if (search && !line.toLowerCase().includes(search)) return false;
    return true;
  });

  logsEls.pane.innerHTML = '';
  for (const line of filtered) {
    const span = document.createElement('span');
    span.className = `log-line ${levelOfLine(line)}`;
    span.textContent = line + '\n';
    logsEls.pane.appendChild(span);
  }
  if (filtered.length === 0) {
    logsEls.pane.textContent = '(no lines match the current filter)';
  } else {
    logsEls.pane.scrollTop = logsEls.pane.scrollHeight;
  }
}

logsEls.search.addEventListener('input', renderLogs);
logsEls.filters.forEach((f) => f.addEventListener('change', renderLogs));

logsEls.reveal.addEventListener('click', async () => {
  // Resolve the log directory server-side, then open it. Two reasons we
  // don't construct the path in JS:
  //   1. `OpenerExt::open_path` (and the underlying ShellExecute) does
  //      NOT expand `%LOCALAPPDATA%`-style env-var syntax in path
  //      arguments — the earlier literal-env-var version silently failed.
  //   2. PR #13 established that the canonical log path comes from
  //      `agent_log_path()` in Rust; `dashboard_log_dir` wraps it.
  try {
    const dir = await invoke('dashboard_log_dir');
    if (!dir) {
      alert("Couldn't resolve the log directory (LOCALAPPDATA unset?).");
      return;
    }
    await invoke('dashboard_open_path', { path: dir });
  } catch (e) {
    alert(`Couldn't open log folder: ${e}`);
  }
});

// ---------- diagnostics tab ----------

const diagEls = {
  bundle: document.getElementById('diag-bundle'),
  rebuild: document.getElementById('diag-rebuild'),
  copy: document.getElementById('diag-copy'),
};

async function refreshDiagnostics() {
  try {
    const text = await invoke('dashboard_diagnostics_bundle');
    diagEls.bundle.textContent = text;
  } catch (e) {
    diagEls.bundle.textContent = `(diagnostics failed: ${e})`;
  }
}

diagEls.rebuild.addEventListener('click', refreshDiagnostics);

diagEls.copy.addEventListener('click', async () => {
  const text = diagEls.bundle.textContent;
  try {
    await invoke('dashboard_copy_to_clipboard', { text });
    diagEls.copy.textContent = 'Copied ✓';
    setTimeout(() => (diagEls.copy.textContent = 'Copy to clipboard'), 1500);
  } catch (e) {
    alert(`Copy failed: ${e}`);
  }
});

// ---------- try-to-break-it probes ----------

document.querySelectorAll('[data-action]').forEach((btn) => {
  btn.addEventListener('click', async (e) => {
    if (e.target.closest('table.accounts-table')) return; // accounts tab handled above
    const action = btn.dataset.action;
    const row = btn.closest('tr[data-probe]');
    if (!row) return;
    const result = row.querySelector('.probe-result');
    if (action === 'probe-lan-reach') {
      try {
        const res = await invoke('dashboard_probe_lan_reach');
        result.className = 'probe-result ok';
        result.textContent = `✓ ${res.bind_address} (loopback only)`;
      } catch (err) {
        result.className = 'probe-result fail';
        result.textContent = `✗ ${err}`;
      }
    } else if (action === 'probe-meta-sidecar') {
      const cfg = btn.dataset.cfg;
      const email = btn.dataset.email;
      if (!cfg || !email) {
        result.className = 'probe-result info';
        result.textContent = 'pick an account from the Accounts tab first';
        return;
      }
      try {
        const res = await invoke('dashboard_probe_meta_sidecar', { configId: cfg, email });
        result.className = 'probe-result info';
        result.textContent = `${res.fields.length} fields, all plaintext-by-design`;
      } catch (err) {
        result.className = 'probe-result fail';
        result.textContent = `✗ ${err}`;
      }
    } else if (action === 'lock-now') {
      try {
        await invoke('dashboard_lock_now');
        result.className = 'probe-result ok';
        result.textContent = '✓ caches cleared — next op will re-prompt Hello';
      } catch (err) {
        result.className = 'probe-result fail';
        result.textContent = `✗ ${err}`;
      }
    }
  });
});

// ---------- bootstrap ----------

(async function init() {
  await refreshStatus();
  await refreshAccounts();
  await refreshLogs();
  await refreshDiagnostics();

  // Live polling, paused when the document is hidden.
  setInterval(() => {
    if (document.visibilityState === 'visible') refreshStatus();
  }, STATUS_POLL_MS);
  setInterval(() => {
    const isLogsVisible =
      document.visibilityState === 'visible' &&
      document.querySelector('[data-tab="logs"]').classList.contains('active');
    if (isLogsVisible) refreshLogs();
  }, LOGS_POLL_MS);

  // Refresh accounts when the agent emits 'device-enrolled' (forget /
  // sign-in / enroll all fire it).
  if (window.__TAURI__.event) {
    window.__TAURI__.event.listen('device-enrolled', () => {
      refreshAccounts();
    });
  }
})();
