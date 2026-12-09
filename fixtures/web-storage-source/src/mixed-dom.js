// The DOM-XSS check: one sink from a posted message, one only from storage.
window.addEventListener('message', (event) => {
  document.querySelector('#a').innerHTML = event.data;
});

export function restore() {
  document.querySelector('#b').innerHTML = sessionStorage.getItem('draft');
}

restore();
