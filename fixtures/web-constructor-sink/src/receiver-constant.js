import { Socket } from 'tinyws';

// NEGATIVE: neither the receiver nor the argument comes from the message.
window.addEventListener('message', (event) => {
  console.log(event.data);
  const fixed = new Socket('wss://static.example.test');
  return fixed.isAllowedBy('wss://partner.example.test');
});
