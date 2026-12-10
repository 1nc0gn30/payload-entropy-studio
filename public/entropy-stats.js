/*
 * entropy-stats.js — pure, framework-free statistical helpers for
 * Payload Entropy Studio. Mirrors the Python engine's chi-square
 * goodness-of-fit assessment exactly (src/payload_entropy_studio/entropy_engine.py).
 *
 * Exposed as global `EntropyStats` in the browser and CommonJS in node
 * so the same functions are unit-testable with `node --test`.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.EntropyStats = factory();
})(typeof self !== 'undefined' ? self : this, function factory() {
  'use strict';

  /**
   * Chi-square goodness-of-fit statistic for byte-value distribution.
   * Compares observed byte frequencies against the expected uniform
   * distribution (length / 256). ~255 for crypto/random data; thousands
   * for structured text/code.
   * @param {Uint8Array|number[]} bytes  Input byte array.
   * @param {number} [length] Optional explicit length (bytes.length used if omitted).
   * @returns {number} Chi-square statistic rounded to 4 decimal places (0.0 if empty).
   */
  function computeChiSquare(bytes, length) {
    const len = length !== undefined ? length : (bytes ? bytes.length : 0);
    if (!len || len <= 0) return 0.0;
    const expected = len / 256.0;
    const counts = new Array(256).fill(0);
    for (let i = 0; i < bytes.length; i++) counts[bytes[i]]++;
    let chiSq = 0.0;
    for (let b = 0; b < 256; b++) {
      const obs = counts[b];
      chiSq += ((obs - expected) * (obs - expected)) / expected;
    }
    return Math.round(chiSq * 10000) / 10000;
  }

  /**
   * Chi-square assessment mirroring the Python engine:
   *   length >= 256 : <310 Highly Uniform (Crypto/Packed) | <600 Moderately Uniform (Compressed) | else Non-Uniform
   *   length <  256 : Short Sample (Low Statistical Power)
   * @param {number} chiSq
   * @param {number} length
   * @returns {{label: string, tone: string}}
   */
  function assessChiSquare(chiSq, length) {
    const len = length !== undefined ? length : 0;
    if (len >= 256) {
      if (chiSq < 310) return { label: 'Highly Uniform (Crypto/Packed)', tone: 'red' };
      if (chiSq < 600) return { label: 'Moderately Uniform (Compressed)', tone: 'yellow' };
      return { label: 'Non-Uniform (Structured Text/Code)', tone: 'green' };
    }
    return { label: 'Short Sample (Low Statistical Power)', tone: 'neutral' };
  }

  /**
   * Heuristic packing/encryption confidence score [0-100], mirroring the
   * Python engine's `score` accumulation exactly.
   * @param {number} shannon  Shannon entropy in bits/byte.
   * @param {number} chiSq    Chi-square statistic.
   * @param {number} length   Input length in bytes.
   * @returns {number}
   */
  function packingScore(shannon, chiSq, length) {
    const len = length !== undefined ? length : 0;
    let score = 0.0;
    if (shannon >= 7.2) score += 45.0;
    else if (shannon >= 6.5) score += 30.0;
    else if (shannon >= 5.8) score += 15.0;

    if (len >= 256 && chiSq < 350) score += 25.0;
    else if (len >= 256 && chiSq < 600) score += 15.0;

    return Math.min(100.0, Math.round(score));
  }

  return {
    computeChiSquare: computeChiSquare,
    assessChiSquare: assessChiSquare,
    packingScore: packingScore
  };
});
