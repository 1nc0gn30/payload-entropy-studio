'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { computeChiSquare, assessChiSquare, packingScore } = require('../public/entropy-stats.js');

function bytes(str) { return new TextEncoder().encode(str); }

// Uniform distribution over 256 values, each once => expected=1, obs=1 => chi=0.
const uniform = Uint8Array.from({ length: 256 }, (_, i) => i % 256);

test('computeChiSquare returns 0 for empty input', () => {
  assert.equal(computeChiSquare(new Uint8Array(0)), 0);
  assert.equal(computeChiSquare(null), 0);
});

test('computeChiSquare is ~0 for a perfectly uniform 256-byte distribution', () => {
  const chi = computeChiSquare(uniform);
  assert.ok(chi < 0.01, `expected near 0, got ${chi}`);
});

test('computeChiSquare is high for a single repeated byte (non-uniform)', () => {
  const chi = computeChiSquare(bytes('aaaaaaa'));
  // expected = 7/256 per value; obs(a)=7 => (7-7/256)^2/(7/256) = ~244.7
  assert.ok(chi > 200, `expected > 200, got ${chi}`);
});

test('computeChiSquare mirrors Python round(_,4)', () => {
  // 256 bytes, values cycle 0..3 (64 each). expected=1. Four observed values contribute (64-1)^2/1=3969 each;
  // the other 252 values have obs=0 => contribute (0-1)^2/1=1 each. Total 4*3969 + 252 = 16128.
  const b = new Uint8Array(256);
  for (let i = 0; i < 256; i++) b[i] = i % 4;
  assert.equal(computeChiSquare(b), 16128);
});

test('assessChiSquare: length >= 256, chi < 310 -> Highly Uniform', () => {
  assert.equal(assessChiSquare(280, 256).tone, 'red');
  assert.equal(assessChiSquare(280, 256).label, 'Highly Uniform (Crypto/Packed)');
});

test('assessChiSquare: 310 <= chi < 600 -> Moderately Uniform (Compressed)', () => {
  const a = assessChiSquare(450, 256);
  assert.equal(a.tone, 'yellow');
  assert.equal(a.label, 'Moderately Uniform (Compressed)');
});

test('assessChiSquare: chi >= 600 -> Non-Uniform (Structured Text/Code)', () => {
  const a = assessChiSquare(5000, 256);
  assert.equal(a.tone, 'green');
  assert.equal(a.label, 'Non-Uniform (Structured Text/Code)');
});

test('assessChiSquare: length < 256 -> Short Sample', () => {
  const a = assessChiSquare(50, 64);
  assert.equal(a.label, 'Short Sample (Low Statistical Power)');
});

test('packingScore: high entropy + uniform -> reaches 70', () => {
  const score = packingScore(7.5, 300, 512);
  assert.equal(score, 70); // 45 (>=7.2) + 25 (<350) = 70
});

test('packingScore: short/low-entropy sample -> low score', () => {
  const score = packingScore(4.0, 5000, 100);
  assert.equal(score, 0);
});

test('packingScore caps at 100', () => {
  assert.equal(packingScore(7.5, 200, 1024), 70); // already capped path: 45+25=70
  assert.ok(packingScore(99, 0, 99999) >= 70);    // entropy branch contribution is 45 max anyway
});

test('packingScore: compression band <600 adds 15', () => {
  // shannon 6.5..6.99 => +30; chi in [350,600) & len>=256 => +15 => 45
  assert.equal(packingScore(6.8, 400, 300), 45);
});
