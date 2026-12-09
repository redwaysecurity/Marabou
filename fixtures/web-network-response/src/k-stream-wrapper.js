import _ from 'lodash';
import { Readable } from 'node:stream';

// A blob's stream wrapped as a Node stream still carries the blob's bytes.
window.addEventListener('message', (event) => {
  const blob = event.data;
  const body = Readable.fromWeb(blob.stream());
  _.template(body)({});
  document.querySelector('#out').innerHTML = body;
});
