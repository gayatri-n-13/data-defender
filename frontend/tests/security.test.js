import test from 'node:test';
import assert from 'node:assert/strict';
import { findBreachCount, luhn, makeMaskedReport, mask, scanText, sha1Hex, strengthFor } from '../src/security.js';

test('scanner finds supported identifiers, orders them by position, and masks values', () => {
  const findings = scanText('email: Alex@example.com\nphone: +91 9876543210\nidentity: 1234 5678 9012\nPAN: ABCDE1234F');
  assert.deepEqual(findings.map(({ type, line }) => [type, line]), [
    ['Email address', 1],
    ['Phone number', 2],
    ['Aadhaar-like number', 3],
    ['PAN-like identifier', 4],
  ]);
  assert.ok(findings.every(item => !item.preview.includes('@') && !item.preview.includes('9876543210')));
});

test('scanner recognizes valid payment cards before overlapping phone patterns', () => {
  const findings = scanText('Card 5555 5555 5555 4444');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].type, 'Payment card');
  assert.equal(luhn('5555 5555 5555 4444'), true);
  assert.equal(luhn('5555 5555 5555 4445'), false);
});

test('scanner ignores invalid card checksums and leaves clean text empty', () => {
  assert.deepEqual(scanText('Card 5555 5555 5555 4445'), []);
  assert.deepEqual(scanText('Nothing sensitive here.'), []);
});

test('mask never returns a complete identifier', () => {
  for (const value of ['1234', '9876543210', '5555555555554444']) {
    assert.notEqual(mask(value), value);
  }
});

test('download report data includes masked findings and never includes source text', () => {
  const raw = 'private.person@example.com';
  const findings = scanText(raw);
  const report = makeMaskedReport(findings, 88, '2026-01-01T00:00:00.000Z');
  const serialized = JSON.stringify(report);
  assert.match(serialized, /private by design|masked findings/i);
  assert.equal(serialized.includes(raw), false);
  assert.deepEqual(Object.keys(report.findings[0]).sort(), ['line', 'preview', 'severity', 'type']);
});

test('password estimate distinguishes empty, weak, and longer mixed passwords', () => {
  assert.equal(strengthFor('').label, 'Not assessed');
  assert.equal(strengthFor('password123').score, 0);
  assert.equal(strengthFor('Sunset!River%Quartz82').label, 'Strong');
});

test('SHA-1 uses uppercase hexadecimal as required by the range API', async () => {
  assert.equal(await sha1Hex('password'), '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8');
});

test('range parser returns matching count and treats omitted suffix as no match', () => {
  const suffix = 'A'.repeat(35);
  const other = 'B'.repeat(35);
  assert.equal(findBreachCount(`${other}:0\n${suffix}:123\n`, suffix), 123);
  assert.equal(findBreachCount(`${other}:0\n`, suffix), 0);
});

test('range parser rejects malformed provider responses instead of reporting a false clean result', () => {
  const suffix = 'A'.repeat(35);
  assert.throws(() => findBreachCount('not-a-range', suffix));
  assert.throws(() => findBreachCount(`${suffix}:999999999999999999999`, suffix));
  assert.throws(() => findBreachCount('', suffix));
  assert.throws(() => findBreachCount(`${suffix}:2`, 'bad-suffix'));
});
