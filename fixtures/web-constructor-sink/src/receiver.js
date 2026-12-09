import { Socket } from 'tinyws';

const POLICY = 'wss://partner.example.test';

// The user-derived value is the RECEIVER of the vulnerable method; its argument is a constant.
window.addEventListener('message', (event) => {
  const candidate = new Socket(event.data);
  return candidate.isAllowedBy(POLICY);
});
