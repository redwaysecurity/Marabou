import { Socket } from 'tinyws';

// `new X(input)` with a named import: the constructor argument is the sink.
window.addEventListener('message', (event) => {
  const url = event.data;
  const socket = new Socket(url);
  socket.options = {};
});
