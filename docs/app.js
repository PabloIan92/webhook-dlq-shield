import { auditWebhook, formatMarkdownReport, SAMPLES, simulateBackoffSchedule } from './webhook-engine.js';

const headersInput = document.getElementById('headersInput');
const payloadInput = document.getElementById('payloadInput');
const simAttempts = document.getElementById('simAttempts');
const simBase = document.getElementById('simBase');
const simOutage = document.getElementById('simOutage');
const simSummary = document.getElementById('simSummary');
const simBody = document.getElementById('simBody');
const scoreValue = document.getElementById('scoreValue');
const gradeBadge = document.getElementById('gradeBadge');
const providerPill = document.getElementById('providerPill');
const statCrit = document.getElementById('statCrit');
const statHigh = document.getElementById('statHigh');
const statMed = document.getElementById('statMed');
const statBytes = document.getElementById('statBytes');
const hashOutput = document.getElementById('hashOutput');
const findingsList = document.getElementById('findingsList');
const snippetOutput = document.getElementById('snippetOutput');
const toast = document.getElementById('toast');

let lastResult = null;
let activeTab = 'fastapi';

function showToast(msg) {
  toast.textContent = msg;
  toast.classList.remove('hidden');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => toast.classList.add('hidden'), 2400);
}

function fmtSec(sec) {
  if (sec < 60) return `${sec}s`;
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return s ? `${m}m ${s}s` : `${m}m`;
}

function renderSimulation() {
  const sim = simulateBackoffSchedule({
    maxAttempts: Number(simAttempts.value) || 6,
    baseDelaySec: Number(simBase.value) || 15,
    maxDelaySec: 3600,
    outageMinutes: Number(simOutage.value) || 0
  });

  if (sim.summary.recoveredAttempt) {
    simSummary.textContent = `Recovered automatically on attempt #${sim.summary.recoveredAttempt} after ${fmtSec(sim.summary.totalWindowSec)} (zero leads lost).`;
    simSummary.className = 'sim-summary sim-ok';
  } else {
    simSummary.textContent = `Outage exceeded retry window (${fmtSec(sim.summary.totalWindowSec)}). Event quarantined in SQLite WAL DLQ for one-click replay.`;
    simSummary.className = 'sim-summary sim-dlq';
  }

  simBody.textContent = '';
  for (const row of sim.attempts) {
    const tr = document.createElement('tr');
    const c1 = document.createElement('td');
    c1.textContent = `#${row.attempt}`;
    const c2 = document.createElement('td');
    c2.textContent = fmtSec(row.delaySec);
    const c3 = document.createElement('td');
    c3.textContent = fmtSec(row.cumulativeSec);
    const c4 = document.createElement('td');
    const pill = document.createElement('span');
    pill.className = `status-pill status-${row.status === 'RECOVERED' ? 'ok' : row.status === 'DLQ_QUARANTINE' ? 'dlq' : 'fail'}`;
    pill.textContent = row.status;
    c4.appendChild(pill);
    tr.append(c1, c2, c3, c4);
    simBody.appendChild(tr);
  }
}

function renderSnippet() {
  if (!lastResult?.snippets) return;
  snippetOutput.textContent = lastResult.snippets[activeTab] || '';
}

function renderAudit() {
  const res = auditWebhook(payloadInput.value, headersInput.value);
  lastResult = res;
  scoreValue.textContent = String(res.score);
  gradeBadge.textContent = `Grade ${res.grade}`;
  gradeBadge.className = `grade-badge grade-${res.grade.replace('+', 'plus')}`;
  providerPill.textContent = `provider: ${res.provider}`;
  statCrit.textContent = String(res.stats.critical);
  statHigh.textContent = String(res.stats.high);
  statMed.textContent = String(res.stats.medium);
  statBytes.textContent = `${res.payloadBytes}B`;
  hashOutput.textContent = res.idempotencyKey || 'Fix JSON syntax to compute SHA-256 key';

  findingsList.textContent = '';
  if (!res.validJson) {
    const errCard = document.createElement('div');
    errCard.className = 'finding-card sev-CRITICAL';
    errCard.textContent = res.parseError;
    findingsList.appendChild(errCard);
  } else if (res.findings.length === 0) {
    const ok = document.createElement('div');
    ok.className = 'finding-card sev-PASS';
    const strong = document.createElement('strong');
    strong.textContent = 'PASS — All 8 webhook reliability & security checks passed.';
    const p = document.createElement('p');
    p.textContent = 'Payload includes cryptographic signature, immutable event ID, timestamp, versioning, and zero exposed secrets.';
    ok.append(strong, p);
    findingsList.appendChild(ok);
  } else {
    for (const f of res.findings) {
      const card = document.createElement('article');
      card.className = `finding-card sev-${f.severity}`;

      const head = document.createElement('div');
      head.className = 'finding-head';
      const badge = document.createElement('span');
      badge.className = `sev-badge sev-${f.severity}`;
      badge.textContent = `${f.severity} · ${f.ruleId}`;
      head.appendChild(badge);

      const h4 = document.createElement('h4');
      h4.textContent = f.title;

      const ex = document.createElement('code');
      ex.className = 'excerpt';
      ex.textContent = f.excerpt;

      const p = document.createElement('p');
      p.textContent = f.explanation;

      const fix = document.createElement('p');
      fix.className = 'fix-line';
      fix.textContent = `Fix: ${f.remediation}`;

      card.append(head, h4, ex, p, fix);
      findingsList.appendChild(card);
    }
  }
  renderSnippet();
}

document.querySelectorAll('[data-sample]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const key = btn.getAttribute('data-sample');
    const s = SAMPLES[key];
    if (!s) return;
    headersInput.value = s.headers;
    payloadInput.value = s.payload;
    renderAudit();
  });
});

document.querySelectorAll('[data-tab]').forEach((btn) => {
  btn.addEventListener('click', () => {
    activeTab = btn.getAttribute('data-tab');
    document.querySelectorAll('[data-tab]').forEach((b) => b.classList.toggle('active', b === btn));
    renderSnippet();
  });
});

document.getElementById('btnAudit').addEventListener('click', renderAudit);
document.getElementById('btnCopyHash').addEventListener('click', async () => {
  if (!lastResult?.idempotencyKey) return;
  try {
    await navigator.clipboard.writeText(lastResult.idempotencyKey);
    showToast('SHA-256 idempotency key copied');
  } catch {
    showToast('Clipboard unavailable');
  }
});
document.getElementById('btnCopySnippet').addEventListener('click', async () => {
  if (!snippetOutput.textContent) return;
  try {
    await navigator.clipboard.writeText(snippetOutput.textContent);
    showToast('Guard snippet copied');
  } catch {
    showToast('Clipboard unavailable');
  }
});
document.getElementById('btnCopyMd').addEventListener('click', async () => {
  if (!lastResult) return;
  try {
    await navigator.clipboard.writeText(formatMarkdownReport(lastResult));
    showToast('Markdown audit report copied');
  } catch {
    showToast('Clipboard unavailable');
  }
});

[headersInput, payloadInput].forEach((el) => {
  el.addEventListener('input', () => {
    clearTimeout(el._t);
    el._t = setTimeout(renderAudit, 180);
  });
});
[simAttempts, simBase, simOutage].forEach((el) => el.addEventListener('input', renderSimulation));

// Boot with GoHighLevel leaky webhook sample
headersInput.value = SAMPLES.ghlLeadDrop.headers;
payloadInput.value = SAMPLES.ghlLeadDrop.payload;
renderAudit();
renderSimulation();
