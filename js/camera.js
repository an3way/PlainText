// Works out where the camera has to stand, so a few devices fill the free space.
// No Three.js here, so it can be tested without a browser.

// The middle of the smallest circle around all places. Each step moves a little
// towards the place whose edge is furthest away.
export function middleOf(places) {
  let { x, z } = places[0];
  const edge = p => Math.hypot(p.x - x, p.z - z) + p.radius;
  for (let step = 2; step < 400; step++) {
    const far = places.reduce((a, b) => edge(b) > edge(a) ? b : a);
    const centre = Math.hypot(far.x - x, far.z - z);
    if (centre === 0) break;
    const share = edge(far) / centre / step; // aim at the outer edge, not at the centre
    x += (far.x - x) * share;
    z += (far.z - z) * share;
  }
  return [x, z];
}

// The distance from which all places fit, whichever way the map is turned.
// polar is the angle of the camera from straight above. tanX and tanY say how much
// can be seen to each side: half of the free space at distance 1.
export function distanceToFit(places, [middleX, middleZ], { height, targetY, polar, tanX, tanY }) {
  const sin = Math.sin(polar);
  const cos = Math.cos(polar);
  let distance = 0;
  for (const { x, z, radius } of places) {
    // Turning the map moves every edge point on a circle. The outermost one is enough.
    const reach = Math.hypot(x - middleX, z - middleZ) + radius;
    for (let turn = 0; turn < 72; turn++) {
      const angle = turn / 72 * 2 * Math.PI;
      const side = reach * Math.sin(angle);
      const front = reach * Math.cos(angle); // towards the camera
      for (const y of [-targetY, height - targetY]) {
        const nearer = front * sin + y * cos;
        const up = y * sin - front * cos;
        distance = Math.max(distance, Math.abs(side) / tanX + nearer, Math.abs(up) / tanY + nearer);
      }
    }
  }
  return distance;
}
