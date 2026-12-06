import test from 'node:test';
import assert from 'node:assert/strict';
import { auditWebhook, computeDeterministicHash, formatMarkdownReport, SAMPLES, simulateBackoffSchedule } from '../docs/webhook-engine.js';

test('hardenedStripe scores 100 / A+ with zero findings', () => {
  const res = auditWebhook(SAMPLES.hardenedStripe.payload, SAMPLES.hardenedStripe.headers);
  assert.equal(res.score, 100);
  assert.equal(res.grade, 'A+');
  assert.equal(res.provider, 'stripe');
  assert.equal(res.findings.length, 0);
});

test('ghlLeadDrop detects GoHighLevel provider and redacts sk_live secret', () => {
  const res = auditWebhook(SAMPLES.ghlLeadDrop.payload, SAMPLES.ghlLeadDrop.headers);
  assert.equal(res.provider, 'gohighlevel');
  const sec = res.findings.find((f) => f.ruleId === 'WH-004');
  assert.ok(sec, 'expected WH-004');
  assert.ok(!sec.excerpt.includes('sk_live_demo998877665544332211'));
  assert.ok(sec.excerpt.includes('***REDACTED***'));
});

test('SHA-256 deterministic hash matches standard vector', () => {
  assert.equal(
    computeDeterministicHash('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  );
});

test('backoff simulator handles recovery and DLQ quarantine cleanly', () => {
  const rec = simulateBackoffSchedule({ maxAttempts: 6, baseDelaySec: 30, outageMinutes: 2 });
  assert.ok(rec.summary.recoveredAttempt > 0);
  assert.equal(rec.summary.landedInDlq, false);

  const dlq = simulateBackoffSchedule({ maxAttempts: 3, baseDelaySec: 5, outageMinutes: 60 });
  assert.equal(dlq.summary.landedInDlq, true);
  assert.equal(dlq.attempts.at(-1).status, 'DLQ_QUARANTINE');
});

test('invalid JSON returns clean error and markdown formatter works', () => {
  const bad = auditWebhook('{bad json');
  assert.equal(bad.validJson, false);
  const md = formatMarkdownReport(auditWebhook(SAMPLES.stripeLeaky.payload, SAMPLES.stripeLeaky.headers));
  assert.match(md, /Webhook DLQ/);
  assert.match(md, /WH-002/);
});
