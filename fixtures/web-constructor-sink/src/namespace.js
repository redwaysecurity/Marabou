import * as ws from 'tinyws';

// `new ns.X(input, options)` — the first argument is tainted, the second is not.
window.addEventListener('message', (event) => {
  const url = event.data;
  return new ws.Socket(url, { retry: 3 });
});
