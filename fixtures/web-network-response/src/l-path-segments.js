import _ from 'lodash';
import path from 'node:path';

const ROOT = '/srv/app/src';

// The user-controlled segment is not the first argument of path.resolve.
window.addEventListener('message', (event) => {
  const file = event.data;
  _.template(path.resolve(ROOT, file))({});
  document.querySelector('#out').innerHTML = path.join(ROOT, 'views', file);
});
