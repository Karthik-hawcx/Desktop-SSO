// Demo app login — Phase A.5 (Choose-an-Account picker on top of Option B).
//
// On page load:
//   1. Probe the agent. If it's running, list enrolled accounts.
//   2. If 1+ accounts are enrolled, render a Google-style picker. Picking
//      an account triggers Hello and (eventually, once the SDK fork lands)
//      drives the agent-mediated device_challenge flow.
//   3. "Use another account" / no agent → fall back to email + Hawcx flow.
//
// On submit: existing Option B flow (Hello pre-gate → @hawcx/core state
// machine → /api/exchange).

import { HawcxDesktopPresence } from '/sdk/index.js';
// Phase A.2 — load the vendored @hawcx/core (with the device-challenge hook
// patched into device-handler.js) instead of the public CDN copy.
import { createHawcxAuth } from '/vendor/hawcx-core/index.js';

const form = document.getElementById('login-form');
const emailInput = document.getElementById('email');
const button = document.getElementById('login-button');
const status = document.getElementById('status');
const welcome = document.getElementById('welcome');
const welcomeEmail = document.getElementById('welcome-email');
const welcomeMethod = document.getElementById('welcome-method');
const stepArea = document.getElementById('step-area');
const accountPicker = document.getElementById('account-picker');
const accountList = document.getElementById('account-list');
const stepTitle = document.getElementById('step-title');
const stepSub = document.getElementById('step-sub');
const workingTitle = document.getElementById('working-title');
const workingSub = document.getElementById('working-sub');
const consoleIdent = document.getElementById('console-ident');

// Screen state machine ----------------------------------------------------
// Drives the body[data-screen] CSS rules so each phase of the SSO flow has
// its own distinct view (picker → email → verifying → step → cleared).
const STEPS = ['identify', 'verify', 'confirm', 'cleared'];
function setScreen(name) {
  document.body.dataset.screen = name;
  // Map screens onto stepper milestones for the progress indicator.
  const stepperMap = {
    landing:  'identify',
    picker:   'identify',
    email:    'identify',
    verifying:'verify',
    step:     'verify',
    cleared:  'cleared',
  };
  setActiveStep(stepperMap[name] ?? 'identify');
  if (name === 'cleared') consoleIdent.textContent = 'SESSION // ACTIVE';
  else if (name === 'verifying' || name === 'step') consoleIdent.textContent = 'SESSION // IN-FLIGHT';
  else consoleIdent.textContent = 'SESSION // NEW';
}
function setActiveStep(active) {
  const idx = STEPS.indexOf(active);
  document.querySelectorAll('.stepper li').forEach((li, i) => {
    li.classList.remove('is-active', 'is-done');
    if (i < idx) li.classList.add('is-done');
    if (i === idx) li.classList.add('is-active');
  });
}
function setTelemetry(state) {
  const t = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
  if (state.agent !== undefined) {
    t('t-agent', state.agent);
    if (dlAgent) dlAgent.textContent = state.agent;
  }
  if (state.tenant !== undefined) t('t-tenant', state.tenant);
  if (state.tpm !== undefined) t('t-tpm', state.tpm);
  if (state.bio !== undefined) t('t-bio', state.bio);
  if (state.flow !== undefined) t('t-state', state.flow);
}

// === Three-preconditions attestation panel ==============================
// Mirrors SECURITY-ARCHITECTURE.md §1: a signature is impossible without
// (I) Windows user unlocked, (II) Hello passed, (III) TPM present + key
// non-extractable. Each card flips state independently from a single
// /v1/health document; pass `null` for "agent unreachable, all unknown".
function setAttestation(health) {
  const setCard = (id, state, pill, detail) => {
    const card = document.querySelector(`.attest-card[data-cond="${id}"]`);
    if (card) card.dataset.state = state;
    const p = document.getElementById(`attest-${id}-pill`);
    if (p) p.textContent = pill;
    const d = document.getElementById(`attest-${id}-detail`);
    if (d && detail !== undefined) d.textContent = detail;
  };
  const setChip = (id, v) => {
    const el = document.getElementById(id);
    if (el) el.textContent = v;
  };

  if (!health) {
    // Agent unreachable: I = bad (we can't prove the user is unlocked
    // because there's no agent to ask). II + III collapse to unknown.
    setCard('user',  'bad',  'OFFLINE', 'Agent not reachable on 127.0.0.1:4443');
    setCard('hello', 'idle', 'UNKNOWN', 'Awaiting agent');
    setCard('tpm',   'idle', 'UNKNOWN', 'Awaiting agent');
    ['profile', 'kdf', 'wrap', 'sig', 'kex', 'ksp', 'dfp', 'split'].forEach((k) => setChip(`ps-${k}`, '—'));
    return;
  }

  // I — Windows user unlocked.
  // The agent runs in the user's session; reachability ⇒ session active.
  setCard('user', 'ok', 'READY', `Agent v${health.version || '0.1.0'} on 127.0.0.1:4443`);

  // II — Hello passed. preconditions.last_hello_age_seconds is null when
  // no Hello has been observed since startup or last cache clear.
  const age = health.preconditions?.last_hello_age_seconds;
  if (typeof age === 'number') {
    const fresh = age <= 60;
    setCard(
      'hello',
      fresh ? 'ok' : 'warn',
      fresh ? 'VERIFIED' : 'STALE',
      `Last presence ${age}s ago${fresh ? ' (60s TTL)' : ''}`
    );
  } else {
    setCard('hello', 'warn', 'WAITING', 'No Hello observed this session');
  }

  // III — TPM present + key non-extractable.
  const tpm = health.preconditions?.tpm;
  if (tpm?.available) {
    const provider = tpm.provider || 'MS_PLATFORM_CRYPTO_PROVIDER';
    const policy = (tpm.export_policy ?? 0);
    setCard(
      'tpm',
      'ok',
      'BOUND',
      `${provider} · export_policy=${policy} (non-extractable)`
    );
  } else {
    setCard(
      'tpm',
      'bad',
      'NO TPM',
      '/v1/setup_device_full will return 502 TPM_REQUIRED'
    );
  }

  // §12 algorithm-constants strip.
  const p = health.preconditions?.profile;
  if (p) {
    setChip('ps-profile', p.profile);
    setChip('ps-kdf', p.kdf);
    setChip('ps-wrap', p.wrap);
    setChip('ps-sig', p.sig);
    setChip('ps-kex', p.kex);
    setChip('ps-dfp', p.dfp_version);
    setChip('ps-split', p.split);
  }
  setChip('ps-ksp', tpm?.provider || (tpm?.available ? 'MS_PLATFORM_CRYPTO_PROVIDER' : 'unavailable'));
}
// Initial telemetry
const tenantShort = (window.__HAWCX_CONFIG_ID__ || '—').slice(0, 8) + '…';
setTelemetry({ tenant: tenantShort, flow: 'IDLE' });

// === Trust chain + time-to-auth choreography =============================
// When the user kicks off a sign-in, we advance through stages on the
// verifying screen. The actual SDK state machine doesn't expose every
// internal step, so we hand-walk the visualization based on observable
// transitions (Hello fired, state machine onStateChange transitions).
const TC_STAGES = ['agent', 'hello', 'tpm', 'sign', 'idp', 'exchange'];
const tcEl = () => document.getElementById('trust-chain');
const tcLi = (s) => tcEl()?.querySelector(`li[data-stage="${s}"]`);
function tcReset() {
  document.querySelectorAll('#trust-chain li').forEach((li) => {
    li.classList.remove('is-active', 'is-done', 'is-fail');
  });
}
function tcAdvance(target) {
  // Mark all stages up to (and not including) target as done; target = active.
  const idx = TC_STAGES.indexOf(target);
  TC_STAGES.forEach((s, i) => {
    const li = tcLi(s);
    if (!li) return;
    li.classList.remove('is-active', 'is-done', 'is-fail');
    if (i < idx) li.classList.add('is-done');
    if (i === idx) li.classList.add('is-active');
  });
}
function tcMarkAllDone() {
  TC_STAGES.forEach((s) => {
    const li = tcLi(s);
    if (li) { li.classList.remove('is-active', 'is-fail'); li.classList.add('is-done'); }
  });
}

/// Tick the chain forward one stage at a time so the user sees each
/// checkmark draw rather than four flipping at once. Returns a promise
/// that resolves when the target stage is the active one. Stages between
/// the current state and `target` are marked done sequentially with
/// `intervalMs` between each (default 110ms — fast enough to feel
/// responsive, slow enough to register).
async function tcAdvanceStaggered(target, intervalMs = 110) {
  const root = tcEl();
  if (!root) { tcAdvance(target); return; }
  const targetIdx = TC_STAGES.indexOf(target);
  // Find the first stage that isn't already 'is-done'.
  let from = 0;
  for (let i = 0; i < TC_STAGES.length; i++) {
    const li = tcLi(TC_STAGES[i]);
    if (li && !li.classList.contains('is-done')) { from = i; break; }
  }
  for (let i = from; i < targetIdx; i++) {
    const li = tcLi(TC_STAGES[i]);
    if (li) { li.classList.remove('is-active'); li.classList.add('is-done'); }
    // Activate the next stage briefly so the pulsing-blue ring is visible.
    const next = tcLi(TC_STAGES[i + 1]);
    if (next) { next.classList.remove('is-done', 'is-fail'); next.classList.add('is-active'); }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  // Finally make sure target is the active one.
  TC_STAGES.forEach((s, i) => {
    const li = tcLi(s);
    if (!li) return;
    li.classList.remove('is-active', 'is-fail');
    if (i < targetIdx) li.classList.add('is-done');
    else li.classList.remove('is-done');
    if (i === targetIdx) li.classList.add('is-active');
  });
}
function tcFail(target) {
  const li = tcLi(target);
  if (!li) return;
  li.classList.remove('is-active');
  li.classList.add('is-fail');
}

// Elapsed timer for "Cleared in X.XXs". Started on sign-in initiation,
// stopped when the cleared screen renders.
let authStartedAt = null;
let timerHandle = null;
function startAuthTimer() {
  authStartedAt = performance.now();
  const el = document.getElementById('auth-timer-value');
  const tick = () => {
    if (authStartedAt == null || !el) return;
    const s = (performance.now() - authStartedAt) / 1000;
    el.textContent = s.toFixed(2);
  };
  tick();
  if (timerHandle) cancelAnimationFrame(timerHandle);
  const loop = () => { tick(); timerHandle = requestAnimationFrame(loop); };
  timerHandle = requestAnimationFrame(loop);
}
function stopAuthTimer() {
  if (timerHandle) { cancelAnimationFrame(timerHandle); timerHandle = null; }
  if (authStartedAt == null) return null;
  const s = (performance.now() - authStartedAt) / 1000;
  authStartedAt = null;
  return s;
}

// Brand-mark flight animation on Hello success.
function flyBrandMark() {
  document.body.classList.remove('brand-flight');
  // Force a reflow so re-adding the class restarts the animation.
  void document.body.offsetWidth;
  document.body.classList.add('brand-flight');
  setTimeout(() => document.body.classList.remove('brand-flight'), 800);
}

// Dateline + byline glue
const dlDate = document.getElementById('dateline-date');
const dlAgent = document.getElementById('dateline-agent');
const blTenant = document.getElementById('byline-tenant');
function paintDateline(agentStatus) {
  if (dlDate) {
    const d = new Date();
    dlDate.textContent = d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: '2-digit' }).toUpperCase()
      + ' · ' + d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }).toUpperCase();
  }
  if (dlAgent) dlAgent.textContent = agentStatus || dlAgent.textContent;
  if (blTenant) blTenant.textContent = tenantShort;
}
paintDateline('PROBING');
setInterval(() => paintDateline(), 30_000);

// Lazy + null-safe lookup. The `<div id="enroll-area">` was added to the
// welcome section after this script first shipped, so a cached page won't
// have it. If we can't find it, create one inline so the flow still runs.
function getEnrollArea() {
  let el = document.getElementById('enroll-area');
  if (!el && welcome) {
    el = document.createElement('div');
    el.id = 'enroll-area';
    welcome.appendChild(el);
  }
  return el;
}

const presence = HawcxDesktopPresence.create();

// Phase A.3 — the SDK's UAK reads/writes/derive go through the local agent
// over loopback. createCryptoStorage falls back to the original IndexedDB-
// backed CryptoStorage when the agent is unreachable (e.g. on macOS, on a
// Windows box without the agent installed, or while the agent is offline).
//
// Phase A.3.1 — when true, the SDK fork's RemoteCryptoStorage exposes
// executeSetup / executeChallenge / loadCachedCredentials, and the SDK
// runs the agent-driven full byte-exact path. When false, the methods
// are shadowed on the instance after construction and the SDK falls
// back to the Phase A.3 hybrid path.
//
// Default flipped to true after §10.3 acceptance against dev IDP:
// fresh enrollment via /v1/setup_device_full + /v1/device_challenge_full
// succeeded; Incognito sign-in skipped OTP, confirming the agent-side
// UAK is canonical across browser profiles.
const ENABLE_AGENT_FULL_BYTEEXACT = true;

const { createCryptoStorage } = await import('/vendor/hawcx-core/crypto/crypto-storage.js');
const cryptoStorage = await createCryptoStorage({
  agentBaseUrl: 'https://127.0.0.1:4443',
  configId: window.__HAWCX_CONFIG_ID__,
});

if (cryptoStorage && cryptoStorage.isRemote && !ENABLE_AGENT_FULL_BYTEEXACT) {
  // Shadow A.3.1 methods so the SDK fork's `typeof === "function"` checks
  // skip the new branches and the legacy A.3 hybrid path runs.
  // `delete` is a no-op on prototype methods (the methods live on the
  // class, not the instance), so we assign `undefined` as an own property
  // — that DOES shadow the prototype and `typeof` returns "undefined".
  cryptoStorage.executeSetup = undefined;
  cryptoStorage.executeChallenge = undefined;
  cryptoStorage.loadCachedCredentials = undefined;
}

const auth = createHawcxAuth({
  configId: window.__HAWCX_CONFIG_ID__,
  apiBase: window.__HAWCX_BASE_URL__,
  cryptoStorage,
});

let agentUsedThisFlow = false;
// Flow telemetry — whether this sign-in entered through the picker (no
// email typed, no OTP) and whether any state-machine step required input.
let flowFromPicker = false;
let flowSawInputStep = false;

// On page load: probe agent + render picker. Decide the initial screen.
init().catch((e) => console.warn('init:', e));

async function init() {
  const health = await fetchAgentHealth();
  const reachable = health !== null;
  setTelemetry({ agent: reachable ? 'ONLINE' : 'OFFLINE', tpm: tpmStateFromHealth(health) });
  setAttestation(health);
  setAgentBanner(!reachable);
  await renderAccountPicker();
  const accounts = await presence.listAccounts();
  document.body.dataset.hasAccounts = accounts.length ? 'true' : 'false';
  setScreen(accounts.length ? 'picker' : 'landing');
}

/// Fetch /v1/health and return the parsed body, or null if unreachable.
/// 600ms timeout matches probeAgentFresh.
async function fetchAgentHealth() {
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 600);
    const resp = await fetch('https://127.0.0.1:4443/v1/health', {
      method: 'GET',
      signal: ctrl.signal,
      mode: 'cors',
      credentials: 'omit',
      cache: 'no-store',
    });
    clearTimeout(timer);
    if (!resp.ok) return null;
    return await resp.json();
  } catch {
    return null;
  }
}

/// Map /v1/health TPM fields onto a telemetry label.
//   ACTIVE — agent has a TPM, A.4 path is the only enrollment route.
//   NO TPM — TPM-less Windows, or RealBackend init failed; agent will
//            return 502 TPM_REQUIRED on /v1/setup_device_full.
//   —      — agent unreachable, can't tell.
//
// (Pre-PR-3 there was a STANDBY state for "TPM present but operator
// disabled the A.4 path via HAWCX_TPM_RESIDENT_UAK=0". The toggle is
// gone now so STANDBY is unreachable.)
function tpmStateFromHealth(health) {
  if (!health) return '—';
  if (health.tpm_available) return 'ACTIVE';
  return 'NO TPM';
}

// presence.isAvailable() caches the result for the page lifetime via the
// agent-client module. For the banner's "Re-check" button we need a fresh
// probe — bypass the cache by clearing the agent-client's internal state
// (we re-import to get a clean module each time? no — module imports are
// memoized too). Cleanest: export an explicit reset on agent-client. Until
// then, do a manual fetch ourselves.
async function probeAgentFresh() {
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 600);
    const resp = await fetch('https://127.0.0.1:4443/v1/health', {
      method: 'GET',
      signal: ctrl.signal,
      mode: 'cors',
      credentials: 'omit',
      cache: 'no-store',
    });
    clearTimeout(timer);
    return resp.ok;
  } catch {
    return false;
  }
}

function setAgentBanner(visible) {
  const b = document.getElementById('agent-banner');
  if (b) b.hidden = !visible;
}

// Wire global secondary actions (use-other / back / sign-out)
document.addEventListener('click', async (evt) => {
  const target = evt.target.closest('[data-action]');
  if (!target) return;
  const action = target.dataset.action;
  if (action === 'use-other') {
    auth.reset();
    emailInput.value = '';
    setScreen('email');
    setTimeout(() => emailInput.focus(), 50);
  } else if (action === 'back-to-picker') {
    auth.reset();
    setScreen('picker');
  } else if (action === 'sign-out') {
    auth.reset();
    init();
  } else if (action === 'show-agent-help') {
    const help = document.getElementById('agent-help');
    if (help) help.hidden = !help.hidden;
  } else if (action === 'retry-agent') {
    target.disabled = true;
    target.textContent = 'Checking…';
    const health = await fetchAgentHealth();
    const ok = health !== null;
    setTelemetry({ agent: ok ? 'ONLINE' : 'OFFLINE', tpm: tpmStateFromHealth(health) });
    setAttestation(health);
    setAgentBanner(!ok);
    target.disabled = false;
    target.textContent = 'Re-check';
    if (ok) {
      // Successful re-detection — also reset the cached probe in agent-client
      // by reloading the page (cleanest way without exporting a reset hook).
      window.location.reload();
    }
  }
});

async function renderAccountPicker() {
  const accounts = await presence.listAccounts();
  document.body.dataset.hasAccounts = accounts.length ? 'true' : 'false';
  if (!accounts.length) return;
  accountList.innerHTML = '';
  for (const a of accounts) {
    const li = document.createElement('li');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'account-row';
    btn.innerHTML = `
      <span class="avatar">${initial(a.email)}</span>
      <span class="meta">
        <span class="email">${escapeHtml(a.email)}</span>
        <span class="project">Last enrolled ${formatDate(a.enrolled_at_ms)} · hold to sign in</span>
      </span>`;
    btn.title = `Hawcx Config ID: ${a.config_id}`;
    attachHoldToConfirm(btn, () => signInWithAccount(a));
    li.appendChild(btn);
    accountList.appendChild(li);
  }
}

/**
 * Wire pointer-down hold-to-confirm semantics on a picker row. The user
 * has to hold the row for HOLD_DURATION_MS for the arc to complete and
 * fire the action. A short tap (< HOLD_TAP_MS) also fires — accommodates
 * users who don't realise they need to hold.
 *
 * The arc is drawn via the avatar's `::before` element with a CSS
 * conic-gradient driven by the --hold custom property (0 → 1).
 */
const HOLD_DURATION_MS = 350;
const HOLD_TAP_MS = 140;
function attachHoldToConfirm(el, fire) {
  let holdStart = null;
  let raf = null;
  let fired = false;
  const avatar = el.querySelector('.avatar');

  const reset = () => {
    if (raf) cancelAnimationFrame(raf);
    raf = null;
    holdStart = null;
    el.classList.remove('is-holding');
    el.classList.add('hold-cancel');
    if (avatar) avatar.style.setProperty('--hold', '0');
    setTimeout(() => el.classList.remove('hold-cancel'), 250);
  };

  const tick = () => {
    if (holdStart == null || fired) return;
    const elapsed = performance.now() - holdStart;
    const progress = Math.min(1, elapsed / HOLD_DURATION_MS);
    if (avatar) avatar.style.setProperty('--hold', String(progress));
    if (progress >= 1) {
      fired = true;
      el.classList.remove('is-holding');
      fire();
      return;
    }
    raf = requestAnimationFrame(tick);
  };

  el.addEventListener('pointerdown', (evt) => {
    if (evt.button !== 0) return; // only primary button
    fired = false;
    holdStart = performance.now();
    el.classList.remove('hold-cancel');
    el.classList.add('is-holding');
    if (avatar) avatar.style.setProperty('--hold', '0');
    raf = requestAnimationFrame(tick);
    // Pointer capture so we get the pointerup even if the cursor leaves.
    try { el.setPointerCapture(evt.pointerId); } catch {}
  });
  el.addEventListener('pointerup', (evt) => {
    if (fired) return;
    const dur = holdStart != null ? performance.now() - holdStart : 0;
    if (dur < HOLD_TAP_MS) {
      // Treat very short taps as a fire too — accessibility / discoverability.
      fired = true;
      reset();
      fire();
    } else {
      reset();
    }
    try { el.releasePointerCapture(evt.pointerId); } catch {}
  });
  el.addEventListener('pointercancel', reset);
  el.addEventListener('pointerleave', () => {
    // If the cursor leaves and the user didn't lift, treat as cancel.
    if (holdStart != null && !fired) reset();
  });
  // Keyboard activation also fires immediately (Enter / Space on a focused button)
  el.addEventListener('click', (evt) => {
    if (fired) { evt.preventDefault(); return; }
    // Pointer flow handled the click already if mouse — only reach here for keyboard.
    if (evt.detail === 0) {
      fired = true;
      fire();
    }
  });
}

async function signInWithAccount(account) {
  auth.reset();
  lastRendered = { status: null, stepType: null };
  flowFromPicker = true;
  flowSawInputStep = false;

  emailInput.value = account.email;
  button.disabled = true;
  agentUsedThisFlow = true;

  startAuthTimer();
  tcReset();
  setScreen('verifying');
  workingTitle.textContent = `Signing in as ${account.email}`;
  workingSub.textContent = 'Hello fires once when the agent unwraps your device key.';
  setTelemetry({ flow: 'CONTACTING AGENT', bio: 'AWAITING' });
  status.textContent = `Initiating Hawcx clearance for ${account.email}`;

  // Single-Hello flow: skip the pre-flight presence prompt. The agent's
  // wrap-key derivation (tpm.rs) inside /v1/device_challenge_full fires
  // the cryptographic Hello, which is the load-bearing one. The picker
  // click already established account context; a second pre-flight
  // Hello with custom reason text would be UI sugar at the cost of a
  // duplicate prompt.
  tcAdvance('agent');
  const agentReady = await presence.isAvailable();
  if (!agentReady) {
    agentUsedThisFlow = false;
    setTelemetry({ agent: 'OFFLINE', bio: 'SKIPPED' });
    status.textContent = 'Desktop agent unavailable, continuing in browser fallback.';
  } else {
    flyBrandMark();
    setTelemetry({ flow: 'EXCHANGING' });
    status.textContent = 'Agent online — Hello will fire during the device challenge.';
    workingSub.textContent = 'Negotiating with Hawcx — Hello fires when the agent decrypts your device key.';
    // Staggered tick: hello → tpm → sign → idp, each ~120ms apart so the
    // user sees the chain animate rather than flipping instantly. The
    // 'hello' tick advances optimistically; if the user cancels Hello
    // inside `device_challenge_full`, the SDK error handler calls
    // `tcFail('hello')` to mark the chain broken at that stage.
    tcAdvanceStaggered('idp', 120);
  }
  await auth.start(account.email);
}

// Track the last (status, stepType) we rendered so consecutive duplicates
// can be ignored. The SDK occasionally emits the same step twice in quick
// succession (e.g. after auth.reset() + auth.start()) which would otherwise
// re-render the OTP screen and look like the OTP is "coming back".
let lastRendered = { status: null, stepType: null };

auth.onStateChange((state) => {
  const stepType = state.step?.type ?? null;
  const isDuplicate =
    state.status === lastRendered.status &&
    stepType === lastRendered.stepType;
  // Always log so the diagnosis is one console click away.
  console.debug('[hawcx] state →', state.status, stepType ?? '', isDuplicate ? '(dup, suppressed)' : '');
  if (isDuplicate && state.status === 'step') {
    // Same step fired twice — suppress the re-render, keep current UI.
    return;
  }
  lastRendered = { status: state.status, stepType };

  stepArea.innerHTML = '';
  if (state.status === 'idle') return;
  if (state.status === 'loading') {
    setTelemetry({ flow: 'EXCHANGING' });
    workingSub.textContent = 'Talking to Hawcx…';
    return;
  }
  if (state.status === 'error') {
    const msg = state.error?.message ?? 'unknown error';
    // Hello cancel surfaces here as an SDK error (post the single-Hello
    // refactor — the demo no longer has a typed `cancelled` outcome from a
    // pre-flight gate). The error message carries the cancel signal in
    // most state-machine flavors; we treat any error during the verify
    // screen as "Hello chain broke" and fail the 'hello' tick so the
    // trust-chain visualization stops at the right stage.
    const looksLikeCancel = /cancel|hello.*declined|user.*decline/i.test(msg);
    status.textContent = looksLikeCancel
      ? 'Hello prompt cancelled. Sign-in aborted.'
      : `Error: ${msg}`;
    setTelemetry({
      flow: looksLikeCancel ? 'IDLE' : 'ERROR',
      bio: looksLikeCancel ? 'CANCELLED' : 'ERROR',
    });
    tcFail('hello');
    button.disabled = false;
    // Recover to the screen the user came from. Picker-originated sign-ins
    // return to the picker (preserves account-browsing context); form-
    // submit flows return to email entry.
    setScreen(flowFromPicker ? 'picker' : 'email');
    return;
  }
  if (state.status === 'completed') {
    setTelemetry({ flow: 'COMPLETED', bio: 'VERIFIED' });
    // Refresh the three-preconditions panel so card II flips to VERIFIED
    // with a fresh "Last presence Ns ago" — the agent's presence cache
    // was just populated by the gate that drove this flow.
    fetchAgentHealth().then(setAttestation).catch(() => {});
    status.textContent = 'Exchanging authorization code…';
    workingSub.textContent = 'Exchanging code for ID token…';
    tcAdvance('exchange');
    setScreen('verifying');
    const completion = auth.getCompletion();
    if (!completion?.authCode || !completion?.codeVerifier) {
      status.textContent = 'Auth completed but PKCE verifier is missing — cannot exchange.';
      button.disabled = false;
      setScreen('email');
      return;
    }
    exchangeAndShow(completion.authCode, completion.codeVerifier).catch((e) => {
      status.textContent = `Exchange failed: ${e.message}`;
      button.disabled = false;
      setScreen('email');
    });
    return;
  }
  if (state.status === 'step') {
    // The SDK is asking for user input (OTP, method choice, etc). On
    // step entry the trust chain pauses on the most-recent prior stage —
    // we don't tick forward until the user submits successfully.
    const t = state.step?.type;
    // Steps that need a keystroke from the user disqualify the
    // "0 keystrokes" headline on Cleared.
    if (t === 'enter_code' || t === 'enter_totp' || t === 'setup_totp' || t === 'setup_sms' || t === 'select_method') {
      flowSawInputStep = true;
    }
    setScreen('step');
    setTelemetry({ flow: t?.toUpperCase().replace(/_/g, ' ') || 'STEP' });
    renderStep(state.step);
  }
});

form.addEventListener('submit', async (evt) => {
  evt.preventDefault();
  // Wipe stale state-machine state — same reason as signInWithAccount.
  auth.reset();
  lastRendered = { status: null, stepType: null };
  flowFromPicker = false;
  flowSawInputStep = false;

  button.disabled = true;
  agentUsedThisFlow = false;
  const email = emailInput.value.trim();
  if (!email) {
    status.textContent = 'Email is required.';
    button.disabled = false;
    return;
  }

  startAuthTimer();
  tcReset();
  setScreen('verifying');
  workingTitle.textContent = `Signing in as ${email}`;

  // Decide whether to fire Hello upfront. Existing-account path (email is
  // already enrolled in this agent's keystore) needs Hello as the user-
  // presence gate — there is no OTP coming. Brand-new email skips the
  // upfront Hello: the SDK's first sign-in flow demands an email OTP from
  // the IDP, and that OTP is itself the user-presence proof. The Hello
  // for that account fires once at the end (when the user clicks
  // "Remember this device").
  const enrolledAccounts = await presence.listAccounts().catch(() => []);
  const isAlreadyEnrolled = enrolledAccounts.some(
    (a) => a.email === email && a.config_id === window.__HAWCX_CONFIG_ID__
  );

  if (isAlreadyEnrolled) {
    workingSub.textContent = 'Hello fires once when the agent unwraps your device key.';
    setTelemetry({ flow: 'CONTACTING AGENT', bio: 'AWAITING' });

    // Single-Hello flow — see signInWithAccount() for rationale.
    tcAdvance('agent');
    const agentReady = await presence.isAvailable();
    if (!agentReady) {
      agentUsedThisFlow = false;
      setTelemetry({ agent: 'OFFLINE', bio: 'SKIPPED' });
      status.textContent = 'Desktop agent unavailable, continuing in browser fallback.';
    } else {
      flyBrandMark();
      agentUsedThisFlow = true;
      setTelemetry({ flow: 'EXCHANGING' });
      status.textContent = 'Agent online — Hello will fire during the device challenge.';
      workingSub.textContent = 'Negotiating with Hawcx — Hello fires when the agent decrypts your device key.';
      tcAdvance('idp');
    }
  } else {
    // First-time sign-in for this email on this device: SDK will drive
    // the email-OTP step itself. No upfront Hello.
    workingSub.textContent = 'Sending a one-time code to your email…';
    setTelemetry({ flow: 'AWAITING OTP' });
    tcAdvance('idp');
    status.textContent = `New device for ${email}. Verifying email next.`;
  }

  await auth.start(email);
});

function renderStep(step) {
  if (!step) return;
  switch (step.type) {
    case 'select_method': {
      stepTitle.textContent = 'Choose a method';
      stepSub.textContent = `Phase: ${step.phase}`;
      step.methods.forEach((m) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.textContent = m.label ?? m.name;
        b.addEventListener('click', () => auth.selectMethod(m.name));
        stepArea.appendChild(b);
      });
      break;
    }
    case 'enter_code': {
      stepTitle.textContent = 'Enter your code';
      stepSub.textContent = `${step.codeLength}-digit code sent to ${step.destination}`;
      const input = document.createElement('input');
      input.type = 'text';
      input.inputMode = 'numeric';
      input.maxLength = step.codeLength;
      input.placeholder = '••••••';
      const submit = () => auth.submitCode(input.value.trim());
      input.addEventListener('keydown', (e) => { if (e.key === 'Enter') submit(); });
      const row = document.createElement('div');
      row.className = 'row';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = 'Verify';
      // Styling lives in server.js CSS (#step-area .row button:first-child)
      // — uses hawcx-blue-600 + white per the design system. Don't override
      // inline; previous --cyan/--azure references were undefined tokens
      // that fell back to dark-on-dark.
      btn.addEventListener('click', submit);
      const resend = document.createElement('button');
      resend.type = 'button';
      resend.textContent = 'Resend';
      resend.addEventListener('click', () => auth.resend());
      row.append(btn, resend);
      stepArea.append(input, row);
      setTimeout(() => input.focus(), 50);
      break;
    }
    case 'enter_totp':
    case 'setup_totp': {
      stepTitle.textContent = step.type === 'setup_totp' ? 'Set up authenticator' : 'Enter authenticator code';
      stepSub.textContent = step.type === 'setup_totp'
        ? 'Scan the QR in your app then enter the code'
        : '6-digit code from your app';
      const input = document.createElement('input');
      input.type = 'text';
      input.inputMode = 'numeric';
      input.maxLength = 6;
      input.placeholder = '••••••';
      const submit = () => auth.submitTotp(input.value.trim());
      input.addEventListener('keydown', (e) => { if (e.key === 'Enter') submit(); });
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = 'Verify';
      btn.addEventListener('click', submit);
      stepArea.append(input, btn);
      setTimeout(() => input.focus(), 50);
      break;
    }
    case 'setup_sms': {
      stepTitle.textContent = 'Add a phone number';
      stepSub.textContent = 'E.164 format, e.g. +14155551212';
      const input = document.createElement('input');
      input.type = 'tel';
      input.placeholder = '+14155551212';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = 'Send code';
      btn.addEventListener('click', () => auth.submitPhone(input.value.trim()));
      stepArea.append(input, btn);
      setTimeout(() => input.focus(), 50);
      break;
    }
    case 'await_approval': {
      stepTitle.textContent = 'Awaiting approval';
      stepSub.textContent = 'Approve this sign-in on another device';
      break;
    }
    case 'redirect': {
      stepTitle.textContent = 'Redirecting…';
      stepSub.textContent = 'Hawcx is forwarding you to an external provider';
      window.location.href = step.url;
      break;
    }
    default: {
      stepTitle.textContent = `Handling ${step.type}`;
      stepSub.textContent = 'SDK is processing this step internally';
    }
  }
}

async function exchangeAndShow(authCode, codeVerifier) {
  const resp = await fetch('/api/exchange', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ authCode, codeVerifier }),
  });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  const result = await resp.json();
  // The OAuth client returns either { idToken, claims } or just claims —
  // accept both shapes for forward compatibility.
  const claims = result.claims ?? result;
  const display = claims.email || claims.sub || emailInput.value.trim() || 'user';
  welcomeEmail.textContent = display;
  welcomeMethod.textContent = agentUsedThisFlow
    ? 'Cleared via Windows Hello + Hawcx'
    : 'Cleared via Hawcx (no desktop agent)';
  setTelemetry({ flow: 'CLEARED' });

  // Mark every trust-chain stage done before we leave the verifying view —
  // gives the user a brief moment to see all six checkmarks before the
  // cleared screen takes over.
  tcMarkAllDone();
  const elapsed = stopAuthTimer();
  const ttaEl = document.getElementById('tta-seconds');
  if (ttaEl && elapsed != null) ttaEl.textContent = elapsed.toFixed(2);

  // Path-aware headline: zero-keystrokes for picker flows that didn't
  // hit any input step (no OTP), time-to-auth otherwise.
  const ttaTime = document.getElementById('tta-time');
  const ttaZero = document.getElementById('tta-zero');
  const ttaZeroSub = document.getElementById('tta-zero-sub');
  const showZero = flowFromPicker && !flowSawInputStep;
  if (ttaTime && ttaZero) {
    ttaTime.hidden = showZero;
    ttaZero.hidden = !showZero;
    if (showZero && ttaZeroSub && elapsed != null) {
      ttaZeroSub.textContent = `picker → biometric → cleared in ${elapsed.toFixed(2)}s · 0 passwords typed`;
    }
  }

  await new Promise((r) => setTimeout(r, 300));
  flyBrandMark();
  setScreen('cleared');
  status.textContent = '';
  stepArea.innerHTML = '';
  button.disabled = false;

  // Offer to enroll this device locally so future sign-ins surface in the
  // picker. Each sign-in REPLACES the enroll button (we use a dedicated
  // #enroll-area container) so a stale email from a prior session never
  // lingers in the DOM.
  const enrollArea = getEnrollArea();
  if (!enrollArea) return;
  enrollArea.innerHTML = '';
  const accounts = await presence.listAccounts().catch(() => []);
  const alreadyEnrolled = accounts.some(
    (a) => a.email === display && a.config_id === window.__HAWCX_CONFIG_ID__
  );
  if (alreadyEnrolled) {
    const note = document.createElement('p');
    note.textContent = `${display} is already remembered on this device. Future sign-ins skip the email code.`;
    enrollArea.appendChild(note);
  } else {
    const explainer = document.createElement('p');
    explainer.className = 'enroll-explainer';
    explainer.textContent =
      'Skip the email code on every sign-in. Your device key is stored locally and unlocked only by Windows Hello.';
    enrollArea.appendChild(explainer);

    const enroll = document.createElement('button');
    enroll.type = 'button';
    enroll.textContent = 'Remember this device';
    enroll.title =
      'Persists a local device record (DPAPI-encrypted under your Windows ' +
      'user) so this email shows up in the Hawcx picker on the next sign-in. ' +
      'Hello fires once to derive the wrap key.';
    enroll.addEventListener('click', async () => {
      enroll.disabled = true;
      enroll.textContent = 'Enrolling…';
      try {
        // Single write: agent persists a local DeviceRecord (DPAPI/TPM-
        // wrapped) under (config_id, email) so the picker can display the
        // account on next page load. The IDP-side device record was
        // already created by the SDK's first-sign-in `setup_device` call
        // (using its in-browser UAK + IndexedDB). Future logins are
        // recognized server-side without an additional `account_manage`
        // round trip.
        await presence.enrollLocalDevice({
          configId: window.__HAWCX_CONFIG_ID__,
          email: display,
          domain: new URL(window.__HAWCX_BASE_URL__).origin,
        });
        enroll.remove();
        const done = document.createElement('p');
        done.textContent = `${display} is now remembered on this device. Future sign-ins use the picker + Windows Hello.`;
        enrollArea.appendChild(done);
        setTelemetry({ flow: 'REMEMBERED' });
        // Re-render the picker so the just-enrolled email shows up if the
        // user navigates back without a page refresh.
        await renderAccountPicker();
      } catch (e) {
        enroll.disabled = false;
        enroll.textContent = `Retry: ${e.message ?? e}`;
      }
    });
    enrollArea.appendChild(enroll);
  }
}

// ---- helpers ----

function initial(email) {
  return (email || '?').slice(0, 1).toUpperCase();
}
function shortConfigId(id) {
  if (!id) return '';
  return id.length > 12 ? `${id.slice(0, 8)}…` : id;
}
function formatDate(ms) {
  if (!ms) return '';
  const d = new Date(ms);
  return d.toLocaleDateString();
}
function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[c]);
}
