// A computed key: the write and the read cannot be matched.
const slot = 'draft-' + document.body.dataset.user;

export function remember() {
  const ref = new URLSearchParams(window.location.search).get('ref');
  localStorage.setItem(slot, ref);
}

export function show() {
  document.querySelector('#out').innerHTML = localStorage.getItem(slot);
}

remember();
show();
