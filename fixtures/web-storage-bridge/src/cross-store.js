// Written to sessionStorage, read from localStorage: different stores, no bridge.
export function remember() {
  sessionStorage.setItem('ref', new URLSearchParams(window.location.search).get('ref'));
}

export function show() {
  document.querySelector('#out').innerHTML = localStorage.getItem('ref');
}

remember();
show();
