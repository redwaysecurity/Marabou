// DOM-XSS fed only by storage: review level, not confirmed.
export function restore() {
  const html = sessionStorage.getItem('draft');
  document.querySelector('#out').innerHTML = html;
}

restore();
