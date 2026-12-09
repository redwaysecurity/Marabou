import _ from 'lodash';

// A direct source reaches the same kind of sink; a stored value is ALSO present.
window.addEventListener('message', (event) => {
  const fallback = sessionStorage.getItem('template');
  document.querySelector('#out').textContent = _.template(event.data || fallback)({});
});
