import _ from 'lodash';
const xhr = new XMLHttpRequest();
xhr.open('GET', '/api/notes');
xhr.addEventListener('load', function () {
  const data = JSON.parse(this.responseText);
  document.querySelector('#out').innerHTML = data.html;
  _.template(data.tpl)({});
});
xhr.send();
