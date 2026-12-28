// Finds out whether something happens at regular times. Used by the story and by the findings.
const CLOSE_TO_MIDDLE = 0.15; // how far a value may be from the middle one
const REGULAR_SHARE = 0.8;    // of all values must be that close
const MIN_REPEATS = 5;
const MIN_INTERVAL = 5;       // seconds, because pages open many connections at once

export const middleValue = values => [...values].sort((a, b) => a - b)[values.length >> 1];

export function isRegular(values) {
  const middle = middleValue(values);
  return values.filter(v => Math.abs(v - middle) <= middle * CLOSE_TO_MIDDLE).length >= values.length * REGULAR_SHARE;
}

// Takes times in order. Returns { interval, spread } in seconds, or null if they are not regular.
export function findRhythm(times) {
  if (times.length < MIN_REPEATS) return null;
  const gaps = times.slice(1).map((time, i) => time - times[i]);
  const interval = middleValue(gaps);
  if (interval < MIN_INTERVAL || !isRegular(gaps)) return null;
  return { interval, spread: middleValue(gaps.map(gap => Math.abs(gap - interval))) };
}
