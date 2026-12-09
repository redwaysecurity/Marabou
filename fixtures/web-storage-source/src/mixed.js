import _ from 'lodash';

// One finding, two sinks: a posted message reaches the first; only a stored value reaches the second.
window.addEventListener('message', (event) => {
  document.querySelector('#a').textContent = _.template(event.data)({});
});

export function restore() {
  const saved = localStorage.getItem('template');
  return _.template(saved)({});
}

restore();
