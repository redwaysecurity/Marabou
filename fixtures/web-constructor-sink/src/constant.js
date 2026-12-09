import { Socket } from 'tinyws';

// NEGATIVE: a posted message exists, but the constructor only ever gets a constant.
window.addEventListener('message', (event) => {
  console.log(event.data);
  return new Socket('wss://static.example.test/feed');
});
