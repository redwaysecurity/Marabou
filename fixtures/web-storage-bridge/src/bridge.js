// URL parameter → localStorage → innerHTML: the same literal key links the write to the read.
export function remember() {
  const ref = new URLSearchParams(window.location.search).get('ref');
  localStorage.setItem('ref', ref);
}

export function show() {
  const saved = localStorage.getItem('ref');
  document.querySelector('#out').innerHTML = saved;
}

remember();
show();
