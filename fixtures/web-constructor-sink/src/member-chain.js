import { Socket } from 'tinyws';

// The argument is a FIELD of the tainted value: the source is `event.data`, the
// argument reads `event.data.url` — neither the whole read nor the root `event`.
window.addEventListener('message', (event) => {
  return new Socket(event.data.url);
});
