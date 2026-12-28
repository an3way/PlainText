// Talks to the worker that holds an open recording. Every question gets its own answer.
export function createEngine() {
  const worker = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
  const waiting = new Map();
  let number = 0;
  worker.onmessage = ({ data: { number: id, answer, error } }) => {
    const { done, fail } = waiting.get(id);
    waiting.delete(id);
    if (error) fail(new Error(error));
    else done(answer);
  };
  worker.onerror = () => {
    for (const { fail } of waiting.values()) fail(new Error('This file could not be read.'));
    waiting.clear();
  };
  return {
    ask: (job, request = {}) => new Promise((done, fail) => {
      waiting.set(++number, { done, fail });
      worker.postMessage({ number, job, ...request });
    }),
    stop: () => worker.terminate(),
  };
}
