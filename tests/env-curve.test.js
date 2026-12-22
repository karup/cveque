import test from 'node:test';
import assert from 'node:assert/strict';
import { curve, springStep } from '../site/env-page/scene.js';
import { freeAngle } from '../site/env-page/layout.js';

test('the layers curve runs down from the upper into the lower', () => {
  const a = { x: 100, y: 50 };
  const b = { x: 300, y: 250 };
  const [p0, p1, p2, p3] = curve(a, b, 'layers');
  const dy = 200;
  assert.deepEqual(p0, a);
  assert.deepEqual(p3, b);
  assert.equal(p1.x, a.x);
  assert.equal(p1.y, a.y + 0.55 * dy);
  assert.equal(p2.x, b.x);
  assert.equal(p2.y, a.y + 0.45 * dy);
});

test('the reach and urgency curves bow to the side', () => {
  const a = { x: 0, y: 0 };
  const b = { x: 100, y: 100 };
  for (const mode of ['reach', 'urgency']) {
    const [, p1, p2] = curve(a, b, mode);
    const cx = (a.x + b.x) / 2 + 0.12 * (b.y - a.y);
    const cy = (a.y + b.y) / 2 - 0.12 * (b.x - a.x);
    assert.deepEqual(p1, { x: cx, y: cy });
    assert.deepEqual(p2, { x: cx, y: cy });
  }
});

test('freeAngle picks a direction inside the box and away from the others', () => {
  const tile = { x: 400, y: 300 };
  const box = { l: 0, t: 0, r: 800, b: 600 };
  const others = [{ x: 400, y: 180 }, { x: 520, y: 300 }]; // up and right are taken
  const angles = freeAngle(tile, others, box);
  assert.ok(Array.isArray(angles) && angles.length > 0);
  const ang = angles[0];
  assert.ok(ang >= 0 && ang < 2 * Math.PI);
  const x = tile.x + Math.cos(ang) * 100;
  const y = tile.y + Math.sin(ang) * 84;
  assert.ok(x >= box.l && x <= box.r && y >= box.t && y <= box.b);
  // it stayed away from the taken directions
  for (const o of others) assert.ok(Math.hypot(o.x - x, o.y - y) > 40);
});

test('freeAngle never points outside a tight box', () => {
  const tile = { x: 400, y: 300 };
  const box = { l: 250, t: 200, r: 550, b: 400 };
  const angles = freeAngle(tile, [], box);
  assert.ok(angles.length > 0);
  for (const ang of angles) {
    const x = tile.x + Math.cos(ang) * 100;
    const y = tile.y + Math.sin(ang) * 84;
    assert.ok(x >= box.l && x <= box.r);
    assert.ok(y >= box.t && y <= box.b);
  }
});

test('freeAngle lists the angles best first', () => {
  const tile = { x: 400, y: 300 };
  const box = { l: 0, t: 0, r: 800, b: 600 };
  const others = [{ x: 400, y: 420 }]; // below is taken
  const angles = freeAngle(tile, others, box);
  const room = (a) => {
    let d = Math.abs(Math.cos(a)) < 0.3 ? 70 : 200;
    for (const o of others) d = Math.min(d, Math.hypot(o.x - (tile.x + Math.cos(a) * 100), o.y - (tile.y + Math.sin(a) * 84)));
    return d;
  };
  for (let i = 1; i < angles.length; i++) {
    assert.ok(room(angles[i - 1]) >= room(angles[i]) - 1e-9, 'best first at ' + i);
  }
});

test('the spring glide settles at the goal and never overshoots far', () => {
  let x = 200;
  let v = 0;
  let max = 200;
  for (let i = 0; i < 400; i++) {
    const s = springStep(x, v, 0, 1);
    x = s.x;
    v = s.v;
    max = Math.min(max, x);
  }
  assert.ok(Math.abs(x) < 0.5, 'settles at the goal, at ' + x);
  assert.ok(max > -30, 'the swing past the goal stays modest, to ' + max);
});

test('the spring step clamps its dt and keeps a standing tile still', () => {
  const s = springStep(0, 0, 0, 99);
  assert.deepEqual(s, { x: 0, v: 0 });
  const t = springStep(10, 0, 0, 1);
  assert.ok(t.x < 10 && t.v < 0, 'walks toward the goal');
});
