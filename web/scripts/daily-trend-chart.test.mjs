import { computeStackedSegments, computeYScale, pickXAxisTickIndices } from "../src/lib/daily-trend-chart-math.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("computeYScale handles zero, negative, and non-finite inputs safely", () => {
  for (const input of [0, -1, -500, Number.NaN, Number.POSITIVE_INFINITY]) {
    const scale = computeYScale(input);
    assert.equal(scale.ticks.length, 4);
    assert.equal(scale.ticks[0], 0);
    assert.equal(scale.ticks[3], scale.maxY);
    assert.ok(scale.maxY > 0);
  }
});

test("computeYScale computes nice 1/2/5 * 10^n step and 4 ticks covering maxValue", () => {
  for (const maxValue of [1, 2, 10, 300, 1200, 4500, 1_234_567, 2_500_000_000]) {
    const { maxY, ticks } = computeYScale(maxValue);
    assert.equal(ticks.length, 4);
    assert.equal(ticks[0], 0);
    assert.equal(ticks[3], maxY);
    assert.ok(maxY >= maxValue, `expected maxY ${maxY} >= ${maxValue}`);
    const step = ticks[1];
    assert.ok(step > 0);
    assert.equal(ticks[2], Number((step * 2).toPrecision(12)));
    assert.equal(ticks[3], Number((step * 3).toPrecision(12)));

    const exp = Math.floor(Math.log10(step));
    const mantissa = Number((step / 10 ** exp).toPrecision(12));
    assert.ok([1, 2, 5].includes(mantissa), `expected 1/2/5 mantissa, got ${mantissa} for ${maxValue}`);
  }
});

test("pickXAxisTickIndices handles empty and single-point datasets", () => {
  assert.deepEqual(pickXAxisTickIndices(0, 6), []);
  assert.deepEqual(pickXAxisTickIndices(10, 0), []);
  assert.deepEqual(pickXAxisTickIndices(1, 6), [0]);
  assert.deepEqual(pickXAxisTickIndices(7, 1), [0]);
});

test("pickXAxisTickIndices preserves start and end without overlap across 7, 30, 90, 365 points", () => {
  assert.deepEqual(pickXAxisTickIndices(7, 10), [0, 1, 2, 3, 4, 5, 6]);

  for (const count of [7, 30, 90, 365]) {
    for (const maxTicks of [2, 4, 6, 8]) {
      const indices = pickXAxisTickIndices(count, maxTicks);
      assert.ok(indices.length <= maxTicks);
      assert.equal(indices[0], 0);
      assert.equal(indices[indices.length - 1], count - 1);
      for (let i = 1; i < indices.length; i++) {
        assert.ok(indices[i] > indices[i - 1], `non-increasing indices for count=${count}: ${indices}`);
      }
    }
  }
});

test("computeStackedSegments handles all zeros and zero maxY safely", () => {
  const zeroPoint = { date: "12-01", input: 0, output: 0, cacheRead: 0 };
  const segs = computeStackedSegments(zeroPoint, 3, 150);
  assert.equal(segs.length, 3);
  for (const seg of segs) {
    assert.equal(seg.height, 0);
    assert.equal(seg.roundTop, false);
    assert.equal(seg.y, 150);
  }

  const badScale = computeStackedSegments({ date: "12-01", input: 10, output: 5, cacheRead: 2 }, 0, 150);
  for (const seg of badScale) {
    assert.equal(seg.height, 0);
    assert.equal(seg.roundTop, false);
  }
});

test("computeStackedSegments rounds top of highest non-zero segment (cacheRead=0 and input-only)", () => {
  const noCache = computeStackedSegments({ date: "12-02", input: 100, output: 50, cacheRead: 0 }, 300, 150);
  assert.deepEqual(
    noCache.map((s) => ({ key: s.key, y: s.y, height: s.height, roundTop: s.roundTop })),
    [
      { key: "input", y: 100, height: 50, roundTop: false },
      { key: "output", y: 75, height: 25, roundTop: true },
      { key: "cacheRead", y: 75, height: 0, roundTop: false },
    ],
  );

  const inputOnly = computeStackedSegments({ date: "12-03", input: 150, output: 0, cacheRead: 0 }, 300, 150);
  assert.equal(inputOnly[0].roundTop, true);
  assert.equal(inputOnly[1].roundTop, false);
  assert.equal(inputOnly[2].roundTop, false);
});

test("computeStackedSegments stacks all three series contiguously for large values", () => {
  const largePoint = {
    date: "12-04",
    input: 120_000_000,
    output: 30_000_000,
    cacheRead: 150_000_000,
  };
  const { maxY } = computeYScale(largePoint.input + largePoint.output + largePoint.cacheRead);
  const plotHeight = 168;
  const segs = computeStackedSegments(largePoint, maxY, plotHeight);

  assert.equal(segs.length, 3);
  assert.equal(segs[0].roundTop, false);
  assert.equal(segs[1].roundTop, false);
  assert.equal(segs[2].roundTop, true);

  assert.ok(Math.abs(segs[0].y + segs[0].height - plotHeight) < 1e-9);
  assert.ok(Math.abs(segs[1].y + segs[1].height - segs[0].y) < 1e-9);
  assert.ok(Math.abs(segs[2].y + segs[2].height - segs[1].y) < 1e-9);
  assert.ok(segs[2].y >= 0);
});
