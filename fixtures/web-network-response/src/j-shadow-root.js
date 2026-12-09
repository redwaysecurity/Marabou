import _ from 'lodash';

// The markup is written into a shadow root; the HOST element is what is handed on.
window.addEventListener('message', (event) => {
  const host = document.createElement('div');
  const shadow = host.attachShadow({ mode: 'open' });
  shadow.innerHTML = event.data;
  _.template(host)({});
  document.querySelector('#out').innerHTML = host;
});
