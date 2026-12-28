import { test } from 'node:test';
import assert from 'node:assert/strict';
import { middleOf, distanceToFit } from '../js/camera.js';

const COMPUTER = { x: 0, z: 0, radius: 2 };

test('the middle lies between the outer edges, not between the centres', () => {
  const [x, z] = middleOf([COMPUTER, { x: 6, z: 0, radius: 1 }]);
  assert.ok(Math.abs(x - 2.5) < 0.05, `x is ${x}`); // the edges are at -2 and 7
  assert.ok(Math.abs(z) < 0.05);
  assert.deepEqual(middleOf([COMPUTER]), [0, 0]);
});

test('from the calculated distance everything fits, from every side', () => {
  const places = [COMPUTER, { x: -4.2, z: -3.4, radius: 1.25 }, { x: 5, z: 2, radius: 1.25 }];
  const middle = middleOf(places);
  const view = { height: 2.4, targetY: 1, polar: 1, tanX: 0.3, tanY: 0.25 };
  const distance = distanceToFit(places, middle, view);
  let widest = 0;
  for (let turn = 0; turn < 360; turn++) {
    const angle = turn * Math.PI / 180;
    // The camera and its directions, worked out here once more in a different way.
    const back = [Math.sin(view.polar) * Math.sin(angle), Math.cos(view.polar), Math.sin(view.polar) * Math.cos(angle)];
    const right = [Math.cos(angle), 0, -Math.sin(angle)];
    const up = [back[1] * right[2] - back[2] * right[1], back[2] * right[0] - back[0] * right[2], back[0] * right[1] - back[1] * right[0]];
    const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
    for (const { x, z, radius } of places) {
      for (let edge = 0; edge < 24; edge++) {
        const around = edge / 24 * 2 * Math.PI;
        for (const y of [0, view.height]) {
          const point = [x + radius * Math.cos(around) - middle[0], y - view.targetY, z + radius * Math.sin(around) - middle[1]];
          const depth = distance - dot(point, back);
          widest = Math.max(widest, Math.abs(dot(point, right)) / depth / view.tanX, Math.abs(dot(point, up)) / depth / view.tanY);
        }
      }
    }
  }
  assert.ok(widest <= 1.01, `reaches ${widest} of the free space`);
  assert.ok(widest > 0.95, `uses only ${widest} of the free space`); // not further away than needed
});
