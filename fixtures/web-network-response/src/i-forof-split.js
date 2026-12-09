import _ from 'lodash';

// The loop iterates a native method's result: `body.split('&')` has no variable of its own.
window.addEventListener('message', (event) => {
  const body = event.data;
  for (const pair of body.split('&')) {
    const value = pair.slice(pair.indexOf('=') + 1);
    _.template(value.replace(/\+/g, ' '))({});
    document.querySelector('#out').innerHTML = value;
  }
});
