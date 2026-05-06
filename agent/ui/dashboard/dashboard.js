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
const STATUS_POLL_MS = 1000;
const LOGS_POLL_MS = 2000;

// Idle auto-lock minutes — UI-only setting persisted in localStorage so the
// user's choice survives page reloads. Server-side TTL/scope live in the
// Rust settings store (see settings.rs / dashboard_get_settings).
const IDLE_KEY = 'hawcx.dashboard.idle_minutes';
const IDLE_DEFAULT_MIN = 5;
function getIdleMinutes() {
  const raw = localStorage.getItem(IDLE_KEY);
  const n = raw === null ? NaN : parseInt(raw, 10);
  return Number.isFinite(n) && n >= 1 && n <= 60 ? n : IDLE_DEFAULT_MIN;
}
function setIdleMinutes(n) {
  localStorage.setItem(IDLE_KEY, String(n));
  resetIdle();
}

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
  const ms = getIdleMinutes() * 60 * 1000;
  idleTimer = setTimeout(async () => {
    try {
      await invoke('dashboard_lock_and_hide');
    } catch (e) {
      console.error('[dashboard] lock_and_hide failed', e);
    }
  }, ms);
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
  restrictedBanner: document.getElementById('restricted-banner'),
  restrictedDetail: document.getElementById('restricted-detail'),
  precondI: document.getElementById('precond-i'),
  precondII: document.getElementById('precond-ii'),
  precondIIDetail: document.getElementById('precond-ii-detail'),
  precondIII: document.getElementById('precond-iii'),
  precondIIIDetail: document.getElementById('precond-iii-detail'),
  // Three precondition rows in document order, indexed I/II/III.
  checks: document.querySelectorAll('li.check'),
  events: document.getElementById('status-events'),
  cProfile: document.getElementById('c-profile'),
  cKdf: document.getElementById('c-kdf'),
  cWrap: document.getElementById('c-wrap'),
  cSig: document.getElementById('c-sig'),
  cKex: document.getElementById('c-kex'),
  cDfp: document.getElementById('c-dfp'),
  cSplit: document.getElementById('c-split'),
};

// Map 'verified / awaiting / unavailable' state to plain-English labels for
// the Status checks. Keeps both the visible word and the className modifier
// in one place — the JS no longer leaks 'READY' / 'AWAITING' all-caps copy.
function applyCheck(el, state, labelOverride) {
  const labels = { ready: 'Verified', warn: 'Pending', fail: 'Unavailable' };
  const cls = state === 'fail' ? 'fail' : state === 'warn' ? 'warn' : 'ready';
  el.className = `check ${cls}`;
  return labelOverride ?? labels[cls];
}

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
    statusEls.topbarTpm.className = `live ${tpm.available ? 'tpm-ready' : 'tpm-unavailable'}`;

    // Banner
    statusEls.banner.hidden = tpm.available;

    // Phase A.6 PR-3 — restricted-mode banner. Surfaces both the
    // self-integrity-failed case (PR-2) and the kill-switch advisory
    // case (PR-3); the agent can't tell the user-facing dashboard
    // apart from the network because both flow through `restricted`.
    if (statusEls.restrictedBanner) {
      const restricted = !!h.restricted;
      statusEls.restrictedBanner.hidden = !restricted;
      if (restricted && statusEls.restrictedDetail && h.integrity) {
        const status = h.integrity.status || 'unknown';
        if (status === 'tampered') {
          statusEls.restrictedDetail.textContent =
            'The agent binary failed an integrity check. Reinstall the agent to recover.';
        } else if (status === 'unsigned') {
          statusEls.restrictedDetail.textContent =
            'This release is unsigned and disallowed by policy. Install the official signed build.';
        } else {
          statusEls.restrictedDetail.textContent =
            'Hawcx has flagged this version. Sign-ins are paused; install the latest agent to recover.';
        }
      }
    }

    // Checks I — Windows session is unlocked. The agent answering /v1/health
    // is the proof; if we got here, the answer is yes.
    statusEls.precondI.textContent = applyCheck(statusEls.checks[0], 'ready', 'Unlocked');

    // Checks II — Hello presence. Pull the configured TTL from the Status
    // tab so the explanation reflects whatever the operator has set.
    const helloAge = h.preconditions.last_hello_age_seconds;
    const helloOk = helloAge !== null && helloAge !== undefined;
    statusEls.precondII.textContent = applyCheck(
      statusEls.checks[1],
      helloOk ? 'ready' : 'warn',
      helloOk ? 'Verified' : 'Awaiting',
    );
    statusEls.precondIIDetail.textContent = helloOk
      ? `Last Hello ${helloAge}s ago.`
      : 'Sign in once — Hello hasn’t fired in the current session window.';

    // Checks III — TPM binding state.
    const tpmState = tpm.ready_to_sign ? 'ready' : tpm.available ? 'warn' : 'fail';
    statusEls.precondIII.textContent = applyCheck(
      statusEls.checks[2],
      tpmState,
      tpm.ready_to_sign ? 'Bound' : tpm.available ? 'Idle' : 'Unavailable',
    );
    statusEls.precondIIIDetail.textContent = tpm.available
      ? `Provider: ${tpm.provider}. The signing key never leaves the chip.`
      : 'No TPM signing backend at startup. New enrollments will fail.';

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
    accountsEls.tbody.innerHTML = `<tr><td colspan="5" class="muted center">load failed: ${e}</td></tr>`;
  }
}

function renderAccounts() {
  const filter = accountsEls.search.value.toLowerCase();
  const rows = accountsCache.filter((a) => a.email.toLowerCase().includes(filter));
  accountsEls.count.textContent = `${rows.length} ${rows.length === 1 ? 'account' : 'accounts'}`;

  if (rows.length === 0) {
    accountsEls.tbody.innerHTML = `<tr><td colspan="5" class="muted center">${
      accountsCache.length === 0 ? '(no accounts enrolled)' : '(no matches)'
    }</td></tr>`;
    return;
  }

  const now = Date.now();
  accountsEls.tbody.innerHTML = '';
  for (const a of rows) {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td>${a.email}</td>
      <td title="${a.config_id}">${shortId(a.config_id)}</td>
      <td>${fmtRelative(now, a.last_used_at_ms)}</td>
      <td>${fmtRelative(now, a.enrolled_at_ms)}</td>
      <td class="actions-col">
        <button type="button" data-action="probe-meta" data-cfg="${a.config_id}" data-email="${a.email}">Probe</button>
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
      activateTab('engineering');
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

// ---------- settings tab ----------

const settingsEls = {
  form: document.getElementById('settings-form'),
  idle: document.getElementById('set-idle-min'),
  helloTtl: document.getElementById('set-hello-ttl'),
  scopeRadios: document.querySelectorAll('input[name="set-presence-scope"]'),
  status: document.getElementById('set-status'),
  save: document.getElementById('set-save'),
  reset: document.getElementById('set-reset'),
};

const SETTINGS_DEFAULTS = {
  idle_minutes: 5,
  presence_ttl_secs: 60,
  presence_scope: 'per-account',
};

function readScopeRadio() {
  for (const r of settingsEls.scopeRadios) if (r.checked) return r.value;
  return 'per-account';
}

function writeScopeRadio(value) {
  for (const r of settingsEls.scopeRadios) r.checked = r.value === value;
}

function flashStatus(text, kind = 'ok') {
  settingsEls.status.textContent = text;
  settingsEls.status.className = `muted setting-status ${kind}`;
  setTimeout(() => {
    settingsEls.status.textContent = '';
    settingsEls.status.className = 'muted setting-status';
  }, 2400);
}

async function loadSettings() {
  // Idle is JS-only (localStorage); the rest comes from the agent so
  // restart-vs-keep-open dashboards see the same persisted truth.
  settingsEls.idle.value = String(getIdleMinutes());

  try {
    const s = await invoke('dashboard_get_settings');
    settingsEls.helloTtl.value = String(s.presence_ttl_secs);
    writeScopeRadio(s.presence_scope);
  } catch (e) {
    flashStatus(`load failed: ${e}`, 'fail');
  }
}

settingsEls.idle.addEventListener('change', () => {
  const n = parseInt(settingsEls.idle.value, 10);
  if (Number.isFinite(n) && n >= 1 && n <= 60) {
    setIdleMinutes(n);
  }
});

settingsEls.form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const ttl = parseInt(settingsEls.helloTtl.value, 10);
  if (!Number.isFinite(ttl) || ttl < 0 || ttl > 3600) {
    flashStatus('Invalid TTL', 'fail');
    return;
  }
  // Validate idle the same way the change handler does (1..=60). Without
  // this, a user typing 999 in the field and clicking Save would write
  // the bad value to localStorage, then getIdleMinutes() would mask it
  // back to the default — the persisted value would silently disagree
  // with what the form shows on next reload.
  const idleN = parseInt(settingsEls.idle.value, 10);
  if (!Number.isFinite(idleN) || idleN < 1 || idleN > 60) {
    flashStatus('Idle minutes must be 1–60', 'fail');
    return;
  }
  const scope = readScopeRadio();
  settingsEls.save.disabled = true;
  try {
    const canonical = await invoke('dashboard_set_settings', {
      presenceTtlSecs: ttl,
      presenceScope: scope,
    });
    settingsEls.helloTtl.value = String(canonical.presence_ttl_secs);
    writeScopeRadio(canonical.presence_scope);
    setIdleMinutes(idleN);
    flashStatus('Saved · caches reset', 'ok');
  } catch (err) {
    flashStatus(`Save failed: ${err}`, 'fail');
  } finally {
    settingsEls.save.disabled = false;
  }
});

settingsEls.reset.addEventListener('click', async () => {
  if (!confirm('Reset all settings to defaults? Hello will fire on the next operation.')) return;
  settingsEls.idle.value = String(SETTINGS_DEFAULTS.idle_minutes);
  settingsEls.helloTtl.value = String(SETTINGS_DEFAULTS.presence_ttl_secs);
  writeScopeRadio(SETTINGS_DEFAULTS.presence_scope);
  setIdleMinutes(SETTINGS_DEFAULTS.idle_minutes);
  try {
    await invoke('dashboard_set_settings', {
      presenceTtlSecs: SETTINGS_DEFAULTS.presence_ttl_secs,
      presenceScope: SETTINGS_DEFAULTS.presence_scope,
    });
    flashStatus('Defaults restored', 'ok');
  } catch (err) {
    flashStatus(`Reset failed: ${err}`, 'fail');
  }
});

// ---------- bootstrap ----------

(async function init() {
  await refreshStatus();
  await refreshAccounts();
  await refreshLogs();
  await refreshDiagnostics();
  await loadSettings();

  // Live polling, paused when the document is hidden.
  setInterval(() => {
    if (document.visibilityState === 'visible') refreshStatus();
  }, STATUS_POLL_MS);
  setInterval(() => {
    const isLogsVisible =
      document.visibilityState === 'visible' &&
      document.querySelector('[data-tab="activity"]').classList.contains('active');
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
