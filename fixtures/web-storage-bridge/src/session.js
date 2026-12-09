// The same chain through sessionStorage.
export function remember() {
  const ref = new URLSearchParams(window.location.search).get('ref');
  sessionStorage.setItem('ref', ref);
}

export function show() {
  document.querySelector('#out').innerHTML = sessionStorage.getItem('ref');
}

remember();
show();
