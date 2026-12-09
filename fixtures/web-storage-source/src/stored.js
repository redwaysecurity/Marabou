import _ from 'lodash';

// The template comes back from storage: second-order input. Nothing else feeds the sink.
export function renderSaved() {
  const saved = window.localStorage.getItem('template');
  return _.template(saved)({ name: 'reader' });
}

document.querySelector('#out').textContent = renderSaved();
