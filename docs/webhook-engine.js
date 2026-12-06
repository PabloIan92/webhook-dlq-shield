// webhook-engine.js
// Zero-dependency ES module for browser and Node.js 20+.

export const RULES = Object.freeze([
  { id: 'WH-001', severity: 'CRITICAL', deduction: 22, title: 'Missing deterministic Event ID / Idempotency Key', description: 'A stable event ID or idempotency key is required to safely deduplicate retries.' },
  { id: 'WH-002', severity: 'CRITICAL', deduction: 20, title: 'Missing HMAC / cryptographic signature header', description: 'Verify each delivery cryptographically using constant-time HMAC before processing.' },
  { id: 'WH-003', severity: 'HIGH', deduction: 14, title: 'Missing event timestamp', description: 'A signed timestamp is required to reject replayed deliveries outside a 5-minute window.' },
  { id: 'WH-004', severity: 'CRITICAL', deduction: 20, title: 'Sensitive secret or payment data exposed in payload', description: 'API keys, tokens, passwords, and raw PAN/CVV must never be transmitted in webhook JSON.' },
  { id: 'WH-005', severity: 'HIGH', deduction: 12, title: 'Missing event type / topic discriminator', description: 'An explicit event type is required for deterministic routing and DLQ quarantine.' },
  { id: 'WH-006', severity: 'MEDIUM', deduction: 10, title: 'Payload creates synchronous handler timeout risk', description: 'Deep nesting (>6), oversized bodies (>32 KB), or large arrays (>50 items) risk 502 timeouts.' },
  { id: 'WH-007', severity: 'MEDIUM', deduction: 8, title: 'Missing schema / API version', description: 'Explicit schema versioning prevents silent deserialization breaks after provider upgrades.' },
  { id: 'WH-008', severity: 'HIGH', deduction: 12, title: 'Missing delivery attempt or correlation metadata', description: 'Trace IDs and delivery attempt headers bound retry storms and speed incident triage.' }
]);

const FIELD_GROUPS = Object.freeze({
  eventId: ['id', 'event_id', 'webhook_id', 'x-github-delivery', 'svix-id'],
  eventType: ['type', 'event', 'topic', 'action', 'x-github-event', 'x-shopify-topic'],
  timestamp: ['created', 'timestamp', 'occurred_at', 'x-webhook-timestamp', 'svix-timestamp'],
  version: ['api_version', 'schema_version', 'version'],
  attempt: ['x-delivery-attempt', 'attempt', 'retry_count'],
  correlation: ['trace_id', 'correlation_id', 'x-request-id', 'request_id'],
  idempotency: ['x-idempotency-key', 'idempotency_key', 'x-request-id'],
  signature: [
    'stripe-signature',
    'x-hub-signature-256',
    'x-shopify-hmac-sha256',
    'x-webhook-signature',
    'svix-signature'
  ]
});

const HEADER_NAMES = Object.freeze({
  'stripe-signature': 'Stripe-Signature',
  'x-hub-signature-256': 'X-Hub-Signature-256',
  'x-shopify-hmac-sha256': 'X-Shopify-Hmac-Sha256',
  'x-webhook-signature': 'X-Webhook-Signature',
  'svix-signature': 'Svix-Signature'
});

function asObject(value) {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
}

function normalizeName(value) {
  return String(value).toLowerCase().replace(/[^a-z0-9_-]/g, '');
}

export function parseHeaders(text) {
  const headers = {};
  for (const line of String(text ?? '').split(/\r?\n/)) {
    const separator = line.indexOf(':');
    if (separator <= 0) continue;
    const key = line.slice(0, separator).trim().toLowerCase();
    const value = line.slice(separator + 1).trim();
    if (key) headers[key] = value;
  }
  return headers;
}

function utf8Bytes(value) {
  return new TextEncoder().encode(String(value));
}

function byteLength(value) {
  return utf8Bytes(value).length;
}

function walk(value, visit, path = '', depth = 1) {
  visit(value, path, depth);
  if (Array.isArray(value)) {
    value.forEach((child, index) => walk(child, visit, `${path}[${index}]`, depth + 1));
  } else if (value && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) {
      walk(child, visit, path ? `${path}.${key}` : key, depth + 1);
    }
  }
}

function findField(payload, headers, names) {
  const wanted = new Set(names.map(normalizeName));
  for (const [key, value] of Object.entries(headers)) {
    if (wanted.has(normalizeName(key)) && value !== '') {
      return { value, path: `headers.${key}` };
    }
  }
  let found = null;
  walk(payload, (value, path) => {
    if (found || !path || value == null || value === '') return;
    const leaf = path.split('.').pop().replace(/\[\d+\]$/, '');
    if (wanted.has(normalizeName(leaf)) && ['string', 'number'].includes(typeof value)) {
      found = { value: String(value), path };
    }
  });
  return found;
}

function hasAnyHeader(headers, names) {
  return names.some((name) => {
    const value = headers[name];
    return value !== undefined && String(value).trim() !== '';
  });
}

export function detectProvider(payloadObj, headersObj) {
  const payload = asObject(payloadObj);
  const headers = {};
  for (const [key, value] of Object.entries(asObject(headersObj))) {
    headers[String(key).toLowerCase()] = String(value ?? '');
  }
  const keys = new Set(Object.keys(headers));
  const payloadText = JSON.stringify(payload).toLowerCase();

  if (keys.has('stripe-signature') || /stripe|payment_intent\.|invoice\.payment_|checkout\.session/.test(payloadText)) return 'stripe';
  if (keys.has('x-shopify-hmac-sha256') || keys.has('x-shopify-topic') || /shopify/.test(payloadText)) return 'shopify';
  if (keys.has('x-hub-signature-256') || keys.has('x-github-event') || keys.has('x-github-delivery')) return 'github';
  if (
    [...keys].some((key) => key.includes('ghl') || key.includes('highlevel') || key.startsWith('x-gohighlevel')) ||
    /leadconnector|gohighlevel|highlevel/i.test(headers['user-agent'] ?? '') ||
    /leadconnector|gohighlevel|highlevel/.test(payloadText)
  ) return 'gohighlevel';
  if (/n8n/.test(headers['user-agent'] ?? '') || /"workflow(id|name)"|"execution(id|mode)"/.test(payloadText)) return 'n8n';
  return 'generic';
}

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

function rotateRight(value, bits) {
  return (value >>> bits) | (value << (32 - bits));
}

export function computeDeterministicHash(str) {
  const input = utf8Bytes(str);
  const bitLength = input.length * 8;
  const paddedLength = Math.ceil((input.length + 9) / 64) * 64;
  const bytes = new Uint8Array(paddedLength);
  bytes.set(input);
  bytes[input.length] = 0x80;

  const view = new DataView(bytes.buffer);
  const highBits = Math.floor(bitLength / 0x100000000);
  const lowBits = bitLength >>> 0;
  view.setUint32(paddedLength - 8, highBits, false);
  view.setUint32(paddedLength - 4, lowBits, false);

  const hash = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);
  const words = new Uint32Array(64);

  for (let offset = 0; offset < paddedLength; offset += 64) {
    for (let i = 0; i < 16; i++) words[i] = view.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const x = words[i - 15];
      const y = words[i - 2];
      const s0 = rotateRight(x, 7) ^ rotateRight(x, 18) ^ (x >>> 3);
      const s1 = rotateRight(y, 17) ^ rotateRight(y, 19) ^ (y >>> 10);
      words[i] = (words[i - 16] + s0 + words[i - 7] + s1) >>> 0;
    }

    let [a, b, c, d, e, f, g, h] = hash;
    for (let i = 0; i < 64; i++) {
      const sum1 = rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25);
      const choose = (e & f) ^ (~e & g);
      const t1 = (h + sum1 + choose + SHA256_K[i] + words[i]) >>> 0;
      const sum0 = rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22);
      const majority = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (sum0 + majority) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }

    hash[0] = (hash[0] + a) >>> 0;
    hash[1] = (hash[1] + b) >>> 0;
    hash[2] = (hash[2] + c) >>> 0;
    hash[3] = (hash[3] + d) >>> 0;
    hash[4] = (hash[4] + e) >>> 0;
    hash[5] = (hash[5] + f) >>> 0;
    hash[6] = (hash[6] + g) >>> 0;
    hash[7] = (hash[7] + h) >>> 0;
  }

  return Array.from(hash, (word) => word.toString(16).padStart(8, '0')).join('');
}

export function simulateBackoffSchedule({
  maxAttempts = 6,
  baseDelaySec = 5,
  maxDelaySec = 3600,
  outageMinutes = 15
} = {}) {
  const attemptsLimit = Math.max(1, Math.min(20, Math.floor(Number(maxAttempts) || 6)));
  const base = Math.max(1, Number(baseDelaySec) || 5);
  const cap = Math.max(base, Number(maxDelaySec) || 3600);
  const outage = Math.max(0, Number(outageMinutes) || 0) * 60;
  const attempts = [];
  let cumulativeSec = 0;
  let recoveredAttempt = null;
  let landedInDlq = false;

  for (let attempt = 1; attempt <= attemptsLimit; attempt++) {
    const rawDelay = Math.min(cap, base * (2 ** (attempt - 1)));
    // Deterministic pseudo-jitter band (~85% of raw exponential delay for planning)
    const delaySec = Math.max(1, Math.round(rawDelay * (0.85 + ((attempt * 7) % 15) / 100)));
    cumulativeSec += delaySec;
    let status;

    if (cumulativeSec >= outage) {
      status = 'RECOVERED';
      recoveredAttempt = attempt;
    } else if (attempt === attemptsLimit) {
      status = 'DLQ_QUARANTINE';
      landedInDlq = true;
    } else {
      status = 'FAIL (Outage)';
    }

    attempts.push({ attempt, delaySec, cumulativeSec, status });
    if (recoveredAttempt !== null || landedInDlq) break;
  }

  return {
    attempts,
    summary: { recoveredAttempt, landedInDlq, totalWindowSec: cumulativeSec, outageSec: outage }
  };
}

function providerSignatureConfig(provider) {
  switch (provider) {
    case 'stripe': return { header: 'stripe-signature', scheme: 'stripe' };
    case 'shopify': return { header: 'x-shopify-hmac-sha256', scheme: 'base64' };
    case 'github': return { header: 'x-hub-signature-256', scheme: 'prefixed-hex' };
    case 'gohighlevel': return { header: 'x-webhook-signature', scheme: 'hex' };
    case 'n8n': return { header: 'x-webhook-signature', scheme: 'hex' };
    default: return { header: 'x-webhook-signature', scheme: 'hex' };
  }
}

function defaultEventPath(provider) {
  if (provider === 'github') return 'headers.x-github-delivery';
  return 'id';
}

export function generateSnippets(analysis = {}) {
  const provider = ['stripe', 'shopify', 'github', 'gohighlevel', 'n8n'].includes(analysis.provider)
    ? analysis.provider
    : 'generic';
  const signature = providerSignatureConfig(provider);
  const headerTitle = HEADER_NAMES[signature.header] || signature.header;
  const eventPath = String(analysis.eventIdPath || defaultEventPath(provider));

  const fastapi = `# FastAPI + SQLite WAL Idempotency & DLQ Guard (${provider})
import hashlib, hmac, json, os, sqlite3, time
from fastapi import FastAPI, Header, HTTPException, Request

app = FastAPI()
SECRET = os.environ["WEBHOOK_SIGNING_SECRET"].encode()
DB = sqlite3.connect("webhook_dlq.db", check_same_thread=False)
DB.execute("PRAGMA journal_mode=WAL;")
DB.execute("CREATE TABLE IF NOT EXISTS events (idem_key TEXT PRIMARY KEY, status TEXT, payload TEXT, created_at REAL)")

@app.post("/webhooks/${provider}")
async def ingest(request: Request, sig: str = Header(alias="${headerTitle}")):
    raw = await request.body()
    expected = hmac.new(SECRET, raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig.split("v1=")[-1].split(",")[0].strip()):
        raise HTTPException(status_code=401, detail="Invalid HMAC signature")

    body = json.loads(raw)
    idem_key = hashlib.sha256(f"${provider}:{body.get('id', '')}:{raw.decode('utf-8', 'ignore')}".encode()).hexdigest()
    try:
        DB.execute("INSERT INTO events VALUES (?, 'QUEUED', ?, ?)", (idem_key, raw.decode(), time.time()))
        DB.commit()
    except sqlite3.IntegrityError:
        return {"ok": True, "duplicate": True, "idempotency_key": idem_key}

    return {"ok": True, "queued": True, "idempotency_key": idem_key}`;

  const nodeExpress = `// Node.js / Express Raw-Body HMAC + SHA-256 Idempotency Guard (${provider})
import crypto from 'node:crypto';
import express from 'express';

const app = express();
const seenKeys = new Set(); // Replace with SQLite WAL / Postgres UNIQUE constraint

app.post('/webhooks/${provider}', express.raw({ type: 'application/json' }), (req, res) => {
  const sig = String(req.header('${headerTitle}') || '');
  const expected = crypto.createHmac('sha256', process.env.WEBHOOK_SIGNING_SECRET).update(req.body).digest('hex');
  const candidate = sig.includes('v1=') ? sig.split('v1=')[1].split(',')[0] : sig.replace(/^sha256=/, '');
  if (candidate.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(expected))) {
    return res.status(401).json({ error: 'Invalid signature' });
  }
  const payload = JSON.parse(req.body.toString('utf8'));
  const idemKey = crypto.createHash('sha256').update(\`${provider}:\${payload.id || ''}\`).digest('hex');
  if (seenKeys.has(idemKey)) return res.status(200).json({ ok: true, duplicate: true, idemKey });
  seenKeys.add(idemKey);
  // Enqueue into DLQ worker asynchronously (never block HTTP 200 on slow CRM calls)
  return res.status(202).json({ ok: true, queued: true, idemKey, eventPath: '${eventPath}' });
});`;

  const n8nCode = `// n8n Code Node: Deterministic Idempotency Key + Replay Window Check (${provider})
const crypto = require('crypto');
const headers = $input.first().json.headers || {};
const body = $input.first().json.body || $input.first().json;
const eventId = body.id || body.event_id || headers['x-idempotency-key'] || '';
const ts = Number(body.created || body.timestamp || headers['x-webhook-timestamp'] || 0);
if (ts && Math.abs(Date.now() / 1000 - ts) > 300) {
  throw new Error('Replay window exceeded (>300s) — route to DLQ');
}
const idemKey = crypto.createHash('sha256')
  .update('${provider}:' + (eventId || JSON.stringify(body)))
  .digest('hex');
return [{ json: { idemKey, provider: '${provider}', eventId, receivedAt: new Date().toISOString(), body } }];`;

  return { fastapi, nodeExpress, n8nCode };
}

function gradeFor(score) {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 70) return 'B';
  if (score >= 55) return 'C';
  if (score >= 35) return 'D';
  return 'F';
}

const SECRET_KEY_RE = /(password|passwd|secret|api_?key|access_?token|private_?key|card_?number|pan|cvv|cvc)/i;
const SECRET_VAL_RE = /(sk_live_[A-Za-z0-9]{8,}|whsec_[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{12,}|Bearer\s+[A-Za-z0-9._-]{12,}|\b(?:\d[ -]*?){15,16}\b)/;

export function auditWebhook(payloadText, headersText = '') {
  const rawPayload = String(payloadText ?? '').trim();
  const headers = parseHeaders(headersText);

  if (!rawPayload) {
    return {
      validJson: false,
      parseError: 'Paste a webhook JSON payload to start the audit.',
      provider: 'generic',
      eventId: null,
      eventType: null,
      idempotencyKey: null,
      payloadBytes: 0,
      maxDepth: 0,
      score: 0,
      grade: 'F',
      stats: { critical: 0, high: 0, medium: 0, totalFindings: 0 },
      findings: [],
      snippets: generateSnippets({ provider: 'generic' }),
      limitations: ['Static client-side inspection cannot verify live HMAC secrets or downstream database latency.']
    };
  }

  let payload;
  try {
    payload = JSON.parse(rawPayload);
  } catch (err) {
    return {
      validJson: false,
      parseError: `Invalid JSON: ${err.message}`,
      provider: 'generic',
      eventId: null,
      eventType: null,
      idempotencyKey: null,
      payloadBytes: byteLength(rawPayload),
      maxDepth: 0,
      score: 0,
      grade: 'F',
      stats: { critical: 0, high: 0, medium: 0, totalFindings: 0 },
      findings: [],
      snippets: generateSnippets({ provider: 'generic' }),
      limitations: ['Fix JSON syntax errors to run full reliability and security checks.']
    };
  }

  const provider = detectProvider(payload, headers);
  const payloadBytes = byteLength(rawPayload);
  const eventIdMatch = findField(payload, headers, [...FIELD_GROUPS.eventId, ...FIELD_GROUPS.idempotency]);
  const eventTypeMatch = findField(payload, headers, FIELD_GROUPS.eventType);
  const timestampMatch = findField(payload, headers, FIELD_GROUPS.timestamp);
  const versionMatch = findField(payload, headers, FIELD_GROUPS.version);
  const attemptOrCorr = findField(payload, headers, [...FIELD_GROUPS.attempt, ...FIELD_GROUPS.correlation]);
  const hasSig = hasAnyHeader(headers, FIELD_GROUPS.signature);

  let maxDepth = 1;
  let largestArray = 0;
  const secretHits = [];
  walk(payload, (val, path, depth) => {
    if (depth > maxDepth) maxDepth = depth;
    if (Array.isArray(val) && val.length > largestArray) largestArray = val.length;
    if (!path || val == null) return;
    const leaf = path.split('.').pop().replace(/\[\d+\]$/, '');
    if (typeof val === 'string' && val.trim() !== '') {
      if (SECRET_KEY_RE.test(leaf) || SECRET_VAL_RE.test(val)) {
        secretHits.push(`${path}: "***REDACTED***"`);
      }
    } else if (typeof val === 'number' && /^(cvv|cvc|card_?number)$/i.test(leaf)) {
      secretHits.push(`${path}: ***REDACTED***`);
    }
  });

  const findings = [];
  const addFinding = (ruleId, excerpt, explanation, remediation) => {
    const rule = RULES.find((r) => r.id === ruleId);
    findings.push({
      id: `${ruleId}-${findings.length + 1}`,
      ruleId,
      severity: rule.severity,
      title: rule.title,
      excerpt,
      explanation,
      remediation
    });
  };

  if (!eventIdMatch) {
    addFinding(
      'WH-001',
      'No id / event_id / X-Idempotency-Key found',
      'Without a deterministic event ID, provider retries after a 502/timeout create duplicate CRM leads or double charges.',
      'Require an immutable event ID (or hash canonical payload + timestamp) and enforce a UNIQUE constraint in SQLite WAL / Postgres.'
    );
  }
  if (!hasSig) {
    addFinding(
      'WH-002',
      'No HMAC signature header present',
      'Anyone who discovers your webhook URL can forge fake leads, invoices, or workflow triggers.',
      `Validate the ${HEADER_NAMES[providerSignatureConfig(provider).header] || 'X-Webhook-Signature'} header against the raw request bytes using constant-time HMAC-SHA256.`
    );
  }
  if (!timestampMatch && !(headers['stripe-signature'] && /\bt=\d+/.test(headers['stripe-signature']))) {
    addFinding(
      'WH-003',
      'No created / timestamp / X-Webhook-Timestamp found',
      'An attacker who intercepts one valid signed webhook can replay it indefinitely without a replay window.',
      'Verify a signed timestamp header and reject deliveries older than 300 seconds.'
    );
  }
  if (secretHits.length > 0) {
    addFinding(
      'WH-004',
      secretHits.slice(0, 3).join('; '),
      'Secrets, API keys, or raw card fields inside webhook JSON end up persisted in logs, DLQ tables, and SaaS traces.',
      'Strip secrets/PAN at the producer and apply a redaction middleware before persisting payloads to your DLQ.'
    );
  }
  if (!eventTypeMatch) {
    addFinding(
      'WH-005',
      'No type / event / topic / action field found',
      'Untyped payloads force brittle duck-typing in n8n/FastAPI handlers and complicate dead-letter routing.',
      'Include an explicit event discriminator (e.g. "type": "lead.created") at the top level or header.'
    );
  }
  if (maxDepth > 6 || payloadBytes > 32768 || largestArray > 50) {
    addFinding(
      'WH-006',
      `bytes=${payloadBytes}, maxDepth=${maxDepth}, maxArray=${largestArray}`,
      'Oversized or deeply nested payloads can exceed provider 5–10s webhook timeouts when processed synchronously.',
      'Acknowledge HTTP 202 within <200ms after persisting to a SQLite WAL / Redis queue and process asynchronously.'
    );
  }
  if (!versionMatch) {
    addFinding(
      'WH-007',
      'No api_version / schema_version / version found',
      'Unversioned webhook schemas break downstream parsers silently when providers ship breaking field changes.',
      'Pin an explicit schema or API version field and route unknown versions to DLQ quarantine with alerts.'
    );
  }
  if (!attemptOrCorr) {
    addFinding(
      'WH-008',
      'No X-Delivery-Attempt / trace_id / correlation_id found',
      'Missing delivery attempt and trace metadata makes retry storms and duplicate deliveries hard to correlate across services.',
      'Propagate X-Request-Id / trace_id and cap retries with exponential backoff + jitter before DLQ quarantine.'
    );
  }

  const deduction = findings.reduce((sum, f) => {
    const rule = RULES.find((r) => r.id === f.ruleId);
    return sum + (rule ? rule.deduction : 0);
  }, 0);
  const score = Math.max(0, 100 - deduction);
  const grade = gradeFor(score);

  const hashSeed = eventIdMatch
    ? `${provider}:${eventIdMatch.value}:${eventTypeMatch?.value || 'event'}`
    : `${provider}:${rawPayload}`;
  const idempotencyKey = computeDeterministicHash(hashSeed);

  const stats = {
    critical: findings.filter((f) => f.severity === 'CRITICAL').length,
    high: findings.filter((f) => f.severity === 'HIGH').length,
    medium: findings.filter((f) => f.severity === 'MEDIUM').length,
    totalFindings: findings.length
  };

  return {
    validJson: true,
    parseError: null,
    provider,
    eventId: eventIdMatch?.value || null,
    eventIdPath: eventIdMatch?.path || null,
    eventType: eventTypeMatch?.value || null,
    idempotencyKey,
    payloadBytes,
    maxDepth,
    score,
    grade,
    stats,
    findings,
    snippets: generateSnippets({ provider, eventIdPath: eventIdMatch?.path }),
    limitations: [
      'Runs 100% locally in your browser (CSP connect-src none): never verifies live provider signing secrets over the network.',
      'Checks static payload/header hygiene; pair with an async SQLite WAL or Postgres DLQ worker to survive real downstream outages.'
    ]
  };
}

export function formatMarkdownReport(result) {
  if (!result.validJson) return `# Webhook Reliability Audit\n\nError: ${result.parseError}\n`;
  const lines = [
    `# Webhook DLQ & Idempotency Audit`,
    ``,
    `- **Score:** ${result.score}/100 (Grade **${result.grade}**)`,
    `- **Detected Provider:** \`${result.provider}\``,
    `- **Deterministic SHA-256 Idempotency Key:** \`${result.idempotencyKey}\``,
    `- **Payload Size / Depth:** ${result.payloadBytes} bytes / depth ${result.maxDepth}`,
    `- **Findings:** ${result.stats.critical} Critical · ${result.stats.high} High · ${result.stats.medium} Medium`,
    ``
  ];
  if (result.findings.length === 0) {
    lines.push(`All 8 webhook reliability & security checks passed.`);
  } else {
    lines.push(`## Findings`, ``);
    for (const f of result.findings) {
      lines.push(`### [${f.severity}] ${f.ruleId} — ${f.title}`);
      lines.push(`- **Signal:** \`${f.excerpt}\``);
      lines.push(`- **Impact:** ${f.explanation}`);
      lines.push(`- **Fix:** ${f.remediation}`, ``);
    }
  }
  return lines.join('\n');
}

export const SAMPLES = Object.freeze({
  ghlLeadDrop: {
    label: 'Leaky GoHighLevel Lead Webhook (No Sig, No ID, Secret Leak)',
    headers: `Content-Type: application/json\nUser-Agent: LeadConnector-Webhook/1.0`,
    payload: JSON.stringify({
      contact: {
        name: 'Jordan Avery',
        email: 'jordan@example.com',
        phone: '+1-555-0192',
        source: 'Facebook Ads',
        api_key: 'sk_live_demo998877665544332211'
      },
      pipeline_stage: 'New Lead',
      value_usd: 4500
    }, null, 2)
  },
  stripeLeaky: {
    label: 'Unverified Stripe Invoice Webhook (Missing Sig & Trace)',
    headers: `Content-Type: application/json`,
    payload: JSON.stringify({
      id: 'evt_3Qx91aLkdIwHu7ix091823',
      type: 'invoice.payment_failed',
      data: {
        object: {
          customer: 'cus_R91a82Klm',
          amount_due: 29900,
          currency: 'usd'
        }
      }
    }, null, 2)
  },
  hardenedStripe: {
    label: 'Hardened Production Stripe Webhook (Score 100 / A+)',
    headers: [
      'Content-Type: application/json',
      'Stripe-Signature: t=1733443200,v1=5257a869e7ecebeda32affa62cdca3fa51cad7e77a0e56ff536d0ce8e108d8bd',
      'X-Request-Id: req_98a7bc12df01',
      'X-Delivery-Attempt: 1'
    ].join('\n'),
    payload: JSON.stringify({
      id: 'evt_1Q9x82LkdIwHu7ixProdSafe',
      api_version: '2025-11-17',
      type: 'invoice.payment_succeeded',
      created: 1733443200,
      trace_id: 'tr_01JFDK98X72K',
      data: {
        object: {
          invoice_id: 'in_1Q9x82',
          customer_id: 'cus_99182',
          amount_paid: 9900,
          currency: 'usd'
        }
      }
    }, null, 2)
  }
});
