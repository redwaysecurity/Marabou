import _ from 'lodash';

// A FIELD of the tainted value, interpolated into a template that initialises a binding.
function openFrame(frame) {
  const position = `${frame.file}:${frame.line || 1}:${frame.column || 1}`;
  _.template(position)({});
  document.querySelector('#out').innerHTML = position;
}

window.addEventListener('message', (event) => {
  openFrame(event.data);
});
