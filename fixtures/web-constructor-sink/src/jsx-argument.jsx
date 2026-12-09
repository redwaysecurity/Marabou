import { Socket } from 'tinyws';

// The constructor's argument is an element tree; the tainted value is a child expression.
window.addEventListener('message', (event) => {
  const label = event.data;
  return new Socket(
    <svg>
      <title>{label}</title>
      <text x="4" y="12">static</text>
    </svg>,
  );
});
